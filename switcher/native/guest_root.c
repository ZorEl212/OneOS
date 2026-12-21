/* OneOS experimental guest root. No host root-manager APIs or host permission DB.
 * GPL-3.0-or-later. Linux/Android, built static for each supported ABI.
 * This is a session runtime, not a security boundary against hostile root code.
 */
#define _GNU_SOURCE
#include <sched.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/ptrace.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <linux/android/binder.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <linux/audit.h>
#include <stddef.h>
#include <fcntl.h>
#include <signal.h>
#include <errno.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#define BASE "/data/adb/oneos"
#define STATE_ADB "/data/oneos_root/adb"
#define STATE_BASE STATE_ADB "/oneos"
#define RUN_DIR "/data/oneos_run"
#define SOCK RUN_DIR "/su.sock"
#define GRANTS BASE "/grants"
#define PACKAGES "/data/system/packages.list"
#define MANAGER "com.fahadali.oneos.guest"
#define MAX_CMD 65536
struct request { uint32_t magic, op, length; };
enum { RUN=1, LIST=2, GRANT=3, REVOKE=4, INFO=5 };
static int write_all(int fd, const void *buf, size_t n) {
    const char *p=buf;
    while(n) { ssize_t k=write(fd,p,n); if(k<0&&errno==EINTR)continue; if(k<=0)return -1; p+=k;n-=(size_t)k; }
    return 0;
}
static void reap(int sig) { (void)sig;while(waitpid(-1,NULL,WNOHANG)>0){} }
static int safe_package(const char *s) {
    if (!*s || strlen(s)>255)return 0;
    for(;*s;s++)if(!((*s>='a'&&*s<='z')||(*s>='A'&&*s<='Z')||(*s>='0'&&*s<='9')||*s=='_'||*s=='.'))return 0;
    return 1;
}
static int safe_id(const char *s) {
    if (!*s || *s=='.' || strlen(s)>127)return 0;
    for(;*s;s++)if(!((*s>='a'&&*s<='z')||(*s>='A'&&*s<='Z')||(*s>='0'&&*s<='9')||*s=='_'||*s=='.'||*s=='-'))return 0;
    return 1;
}
static int package_uid(const char *package, unsigned *uid) {
    FILE *f=fopen(PACKAGES,"re"); if(!f)return 0;
    char line[8192],p[256];unsigned u;int found=0;
    while(fgets(line,sizeof(line),f))if(sscanf(line,"%255s %u",p,&u)==2&&!strcmp(p,package)){*uid=u;found=1;break;}
    fclose(f);return found;
}
static int granted(const char *package,unsigned uid) {
    FILE *f=fopen(GRANTS,"re"); if(!f)return 0;
    char p[256];unsigned u;int found=0;
    while(fscanf(f,"%255s %u\n",p,&u)==2)if(u==uid&&!strcmp(package,p)){found=1;break;}
    fclose(f);return found;
}
static int allowed(unsigned uid) {
    if(uid==0)return 1; /* already-root guest boot helpers */
    FILE *f=fopen(PACKAGES,"re");if(!f)return 0;
    char line[8192],p[256];unsigned u;int found=0;
    while(fgets(line,sizeof(line),f))if(sscanf(line,"%255s %u",p,&u)==2&&u==uid&&granted(p,u)){found=1;break;}
    fclose(f);return found;
}
static int same_root(pid_t pid) {
    char p[64];struct stat peer,own;
    snprintf(p,sizeof(p),"/proc/%d/root",pid);
    return !stat(p,&peer)&&!stat("/",&own)&&peer.st_dev==own.st_dev&&peer.st_ino==own.st_ino;
}
/* Read-only KernelSU live state. The two magic words request a driver fd;
 * they are not Linux's reboot magic. No root profiles/features are changed.
 * ABI follows KernelSU uapi/supercall.h (GPL-2.0), ioctl-first API. */
static int host_audit(void) {
    if(getuid()!=0)return 1;
    int fd=-1;syscall(SYS_reboot,0xDEADBEEFUL,0xCAFEBABEUL,0,&fd);
    if(fd<0){fprintf(stderr,"OneOS: live root-provider audit unsupported\n");return 1;}
    unsigned manager=0;
    if(ioctl(fd,0x80004B0AUL,&manager)){close(fd);return 1;}
    printf("manager %u\n",manager);
    struct {uint16_t count,total;uint32_t uid[65535];} *list=calloc(1,sizeof(*list));
    if(!list){close(fd);return 1;}
    for(unsigned allow=0;allow<2;allow++){
        list->count=65535;
        unsigned long command=_IOC(_IOC_READ|_IOC_WRITE,'K',allow?6:7,4);
        if(ioctl(fd,command,list)){
            struct {uint32_t uid[128],count;uint8_t allow;} legacy={0};
            legacy.allow=(uint8_t)allow;
            if(ioctl(fd,allow?0xC0004B06UL:0xC0004B07UL,&legacy)||legacy.count>=128){free(list);close(fd);return 1;}
            list->count=(uint16_t)legacy.count;list->total=list->count;memcpy(list->uid,legacy.uid,list->count*sizeof(uint32_t));
        }
        if(list->count!=list->total){free(list);close(fd);return 1;}
        for(unsigned i=0;i<list->count;i++){
            struct {uint32_t uid;uint8_t value;} unmount={list->uid[i],0};
            if(ioctl(fd,0xC0004B09UL,&unmount)){free(list);close(fd);return 1;}
            printf("%s %u unmount=%u\n",allow?"allow":"deny",list->uid[i],unmount.value);
        }
    }
    free(list);close(fd);return 0;
}
static int edit_grant(const char *package,int add) {
    unsigned uid;if(!safe_package(package)||!package_uid(package,&uid))return -1;
    int fd=open(GRANTS ".new",O_CREAT|O_EXCL|O_WRONLY|O_CLOEXEC|O_NOFOLLOW,0600);if(fd<0)return -1;
    FILE *out=fdopen(fd,"w"),*in=fopen(GRANTS,"re");char p[256];unsigned u;
    if(!out){close(fd);unlink(GRANTS ".new");return -1;}
    if(in){while(fscanf(in,"%255s %u\n",p,&u)==2)if(strcmp(p,package))fprintf(out,"%s %u\n",p,u);fclose(in);}
    if(add)fprintf(out,"%s %u\n",package,uid);
    int ok=fflush(out)==0&&fsync(fd)==0; if(fclose(out))ok=0;
    if(!ok||rename(GRANTS ".new",GRANTS)){unlink(GRANTS ".new");return -1;}return 0;
}
static void list_apps(int out) {
    FILE *f=fopen(PACKAGES,"re");if(!f)return;
    char line[8192],p[256];unsigned u;
    while(fgets(line,sizeof(line),f))if(sscanf(line,"%255s %u",p,&u)==2&&safe_package(p)&&strcmp(p,MANAGER))
        dprintf(out,"%s %u %d\n",p,u,granted(p,u));
    fclose(f);
}
/* Take exactly three stdio descriptors; close every delivered surplus fd,
 * including padding-sized fourth descriptors and subsequent SCM_RIGHTS headers.
 * The caller closes the retained descriptors even when this returns false. */
static int take_stdio_fds(struct msghdr *msg, int fds[3]) {
    size_t count=0;
    int malformed=0;
    for(struct cmsghdr *cm=CMSG_FIRSTHDR(msg);cm;cm=CMSG_NXTHDR(msg,cm)) {
        size_t remaining=(size_t)((char*)msg->msg_control+msg->msg_controllen-(char*)cm);
        if(cm->cmsg_len<CMSG_LEN(0)){malformed=1;break;}
        size_t length=cm->cmsg_len;
        if(length>remaining){length=remaining;malformed=1;}
        if(cm->cmsg_level!=SOL_SOCKET||cm->cmsg_type!=SCM_RIGHTS)continue;
        size_t bytes=length-CMSG_LEN(0);
        if(bytes%sizeof(int))malformed=1;
        for(size_t i=0;i<bytes/sizeof(int);i++) {
            int fd;memcpy(&fd,(char*)CMSG_DATA(cm)+i*sizeof(int),sizeof(fd));
            if(count<3)fds[count]=fd;else close(fd);
            count++;
        }
    }
    return count==3&&!malformed&&!(msg->msg_flags&(MSG_TRUNC|MSG_CTRUNC));
}
static void serve(int server) {
    /* Serialize management, fork only command jobs. Bound malformed clients. */
    for(;;){
        int c=accept4(server,NULL,NULL,SOCK_CLOEXEC);if(c<0){if(errno==EINTR)continue;exit(1);}
        struct timeval timeout={5,0};setsockopt(c,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout));
        struct ucred cred;socklen_t cl=sizeof(cred);
        char payload[sizeof(struct request)+MAX_CMD],control[CMSG_SPACE(3*sizeof(int))]={0};
        struct iovec iov={payload,sizeof(payload)};struct msghdr msg={0};
        msg.msg_iov=&iov;msg.msg_iovlen=1;msg.msg_control=control;msg.msg_controllen=sizeof(control);
        ssize_t n=recvmsg(c,&msg,MSG_CMSG_CLOEXEC);int fds[3]={-1,-1,-1};int status=126;
        int stdio_valid=n>=0&&take_stdio_fds(&msg,fds);
        struct request r={0};if(n>=(ssize_t)sizeof(r))memcpy(&r,payload,sizeof(r));
        int valid=n>=(ssize_t)sizeof(r)&&r.magic==0x4f535255&&r.length<MAX_CMD&&n==(ssize_t)(sizeof(r)+r.length)&&
            stdio_valid&&fds[0]>=0&&fds[1]>=0&&fds[2]>=0&&
            !getsockopt(c,SOL_SOCKET,SO_PEERCRED,&cred,&cl)&&same_root(cred.pid);
        if(valid){
            char *arg=payload+sizeof(r);arg[r.length]=0;unsigned manager=0;
            int admin=cred.uid==0||(package_uid(MANAGER,&manager)&&cred.uid==manager);
            if(r.op==INFO&&admin){dprintf(fds[1],"OneOS guest root API 1 manager=%s\n",MANAGER);status=0;}
            else if(r.op==LIST&&admin){list_apps(fds[1]);status=0;}
            else if((r.op==GRANT||r.op==REVOKE)&&admin)status=edit_grant(arg,r.op==GRANT)?1:0;
            else if(r.op==RUN&&(admin||allowed(cred.uid))){
                pid_t handler=fork();
                if(handler>0){for(int j=0;j<3;j++)close(fds[j]);close(c);continue;}
                if(handler<0){for(int j=0;j<3;j++)close(fds[j]);close(c);continue;}
                signal(SIGCHLD,SIG_DFL);
                pid_t job=fork();
                if(job==0){
                    close(server);close(c);setsid();
                    for(int j=0;j<3;j++)dup2(fds[j],j);
                    for(int j=0;j<3;j++)if(fds[j]>2)close(fds[j]);
                    clearenv();setenv("PATH","/system_ext/bin:/system/bin:/system/xbin:/data/adb/ksu/bin",1);
                    setenv("HOME","/",1);setenv("USER","root",1);setenv("LOGNAME","root",1);
                    setenv("ANDROID_ROOT","/system",1);setenv("ANDROID_DATA","/data",1);
                    setenv("ANDROID_ART_ROOT","/apex/com.android.art",1);
                    setenv("ANDROID_I18N_ROOT","/apex/com.android.i18n",1);
                    setenv("ANDROID_TZDATA_ROOT","/apex/com.android.tzdata",1);
                    chdir("/");
                    if(!access("/data/oneos_genv.sh",R_OK)){
                        if(r.length)execl("/system/bin/sh","sh","/data/oneos_genv.sh","/system/bin/sh","-c",arg,NULL);
                        else execl("/system/bin/sh","sh","/data/oneos_genv.sh","/system/bin/sh",NULL);
                    }
                    if(r.length)execl("/system/bin/sh","sh","-c",arg,NULL);
                    else execl("/system/bin/sh","sh",NULL);
                    _exit(127);
                }
                close(server);
                if(job>0){int w=0;pid_t got;do{got=waitpid(job,&w,0);}while(got<0&&errno==EINTR);
                    status=got==job?(WIFEXITED(w)?WEXITSTATUS(w):128+WTERMSIG(w)):1;}
                (void)write_all(c,&status,sizeof(status));_exit(0);
            }else dprintf(fds[2],"OneOS: root permission denied; open Guest root in the OneOS guest app.\n");
        }
        (void)write_all(c,&status,sizeof(status));
        for(int j=0;j<3;j++)if(fds[j]>=0)close(fds[j]);close(c);
    }
}
/* Extract only plain files from OneOS's normalized stream. No ZIP installers run
 * as host root. openat(O_NOFOLLOW) checks every directory component. */
static int unpack(const char *dest) {
    int root=open(dest,O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);if(root<0)return 1;
    char header[128],path[1024],buf[16384];unsigned count=0;uint64_t total=0;
    if(!fgets(header,sizeof(header),stdin)||strcmp(header,"ONEOS1\n")){close(root);return 1;}
    for(;;){
        unsigned len,mode;unsigned long long size;
        char extra;
        if(!fgets(header,sizeof(header),stdin)||!strchr(header,'\n')||sscanf(header,"%u %llu %o %c",&len,&size,&mode,&extra)!=3)break;
        if(!len){int extra=fgetc(stdin);close(root);return size==0&&mode==0&&extra==EOF?0:1;}
        if(len>=sizeof(path)||++count>50000||size>536870912ULL||(total+=size)>1073741824ULL)break;
        if(fread(path,1,len,stdin)!=len)break;
        path[len]=0;
        if(path[0]=='/'||memchr(path,0,len)||path[len-1]=='/')break;
        int dir=dup(root),bad=0;char *part=path,*next;
        while((next=strchr(part,'/'))){*next=0;
            if(!*part||!strcmp(part,".")||!strcmp(part,"..")){bad=1;break;}
            if(mkdirat(dir,part,0755)&&errno!=EEXIST){bad=1;break;}
            int child=openat(dir,part,O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);close(dir);dir=child;
            if(dir<0){bad=1;break;}part=next+1;
        }
        if(bad||!strcmp(part,".")||!strcmp(part,"..")){if(dir>=0)close(dir);break;}
        int out=openat(dir,part,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,(mode&0111)?0755:0644);close(dir);if(out<0)break;
        uint64_t left=size;while(left){size_t take=left>sizeof(buf)?sizeof(buf):(size_t)left;
            if(fread(buf,1,take,stdin)!=take||write_all(out,buf,take)){bad=1;break;}left-=take;}
        close(out);if(bad)break;
    }
    close(root);return 1;
}
static int client(int op,const char *arg) {
    int c=socket(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0);if(c<0)return 1;
    struct sockaddr_un addr={.sun_family=AF_UNIX};strcpy(addr.sun_path,SOCK);
    if(connect(c,(struct sockaddr*)&addr,sizeof(addr))){perror("OneOS guest root");close(c);return 1;}
    size_t len=strlen(arg);if(len>=MAX_CMD){close(c);return 1;}
    struct request r={0x4f535255,(uint32_t)op,(uint32_t)len};struct iovec io[2]={{&r,sizeof(r)},{(void*)arg,len}};
    char control[CMSG_SPACE(3*sizeof(int))]={0};struct msghdr msg={0};
    msg.msg_iov=io;msg.msg_iovlen=2;msg.msg_control=control;msg.msg_controllen=sizeof(control);
    struct cmsghdr *cm=CMSG_FIRSTHDR(&msg);cm->cmsg_level=SOL_SOCKET;cm->cmsg_type=SCM_RIGHTS;cm->cmsg_len=CMSG_LEN(3*sizeof(int));
    int fds[3]={0,1,2};memcpy(CMSG_DATA(cm),fds,sizeof(fds));
    if(sendmsg(c,&msg,MSG_NOSIGNAL)<0){perror("sendmsg");close(c);return 1;}
    int status=1;if(recv(c,&status,sizeof(status),MSG_WAITALL)!=(ssize_t)sizeof(status))status=1;close(c);return status;
}
/* Enter a private rslave mount namespace for guest root daemons and lifecycle
 * hooks where /data/adb -> /data/oneos_root/adb, /data/adb/lspd -> selected
 * framework state, and /data/adb/oneos/run/zygisk binds back to the guest's
 * shared zygisk bridge directory (for zygote64/system_server cp64.sock).
 * Keeps /data/adb and /data/adb/lspd mounts out of zygote64 and app namespaces. */
static int enter_root_ns(char **argv) {
    if(unshare(CLONE_NEWNS)||mount(NULL,"/",NULL,MS_REC|MS_SLAVE,NULL)){perror("guest root namespace isolate");return 1;}
    char selected[128]="zygisk_vector";
    FILE *ff=fopen(STATE_BASE "/framework","re");
    if(ff){
        if(fgets(selected,sizeof(selected),ff))selected[strcspn(selected,"\r\n")]=0;
        fclose(ff);
    }
    if(!safe_id(selected)){fprintf(stderr,"OneOS: invalid guest framework id\n");return 1;}
    char lspd_src[256];
    if(snprintf(lspd_src,sizeof(lspd_src),"%s/framework-state/%s/lspd",STATE_BASE,selected)>=(int)sizeof(lspd_src))return 1;
    /* Stage the guest namespace's plain /data/adb/oneos/run/zygisk dir onto
     * STATE_BASE/run/zygisk (local to this rslave namespace), recursively bind
     * STATE_ADB onto /data/adb so /data/adb/oneos/run/zygisk shares the exact
     * same inode as zygote64's view without needing symlinks or /proc/self/fd. */
    struct stat zorig,zafter;
    if(stat(BASE "/run/zygisk",&zorig)){perror("guest root zygisk bridge stat");return 1;}
    if(mount(BASE "/run/zygisk",STATE_BASE "/run/zygisk",NULL,MS_BIND,NULL)||
       mount(NULL,STATE_BASE "/run/zygisk",NULL,MS_PRIVATE,NULL)){perror("guest root zygisk bridge");return 1;}
    if(mount(STATE_ADB,"/data/adb",NULL,MS_BIND|MS_REC,NULL)||
       mount(NULL,"/data/adb",NULL,MS_REC|MS_PRIVATE,NULL)||
       mount(lspd_src,"/data/adb/lspd",NULL,MS_BIND,NULL)||
       mount(NULL,"/data/adb/lspd",NULL,MS_PRIVATE,NULL)){perror("guest root private adb bind");return 1;}
    (void)umount2(STATE_BASE "/run/zygisk",MNT_DETACH);
    struct stat sa,sb;
    if(stat(STATE_ADB,&sa)||stat("/data/adb",&sb)||sa.st_dev!=sb.st_dev||sa.st_ino!=sb.st_ino||
       stat(STATE_ADB "/modules",&sa)||stat("/data/adb/modules",&sb)||sa.st_dev!=sb.st_dev||sa.st_ino!=sb.st_ino||
       stat(BASE "/run/zygisk",&zafter)||zorig.st_dev!=zafter.st_dev||zorig.st_ino!=zafter.st_ino){
        fprintf(stderr,"OneOS: private adb bind identity mismatch\n");return 1;
    }
    setenv("ONEOS_ROOT_NS","1",1);
    execv(argv[0],argv);perror("exec");return 1;
}
/* Isolate framework daemon (e.g. Vector's `mount tmpfs /data/resource-cache`)
 * in a private rslave mount namespace, then prevent its dex2oat helper from
 * entering host init's mount namespace via setns. Inherited across fork/exec;
 * failure is fatal. */
static int guard_exec(char **argv) {
    if(unshare(CLONE_NEWNS)||mount(NULL,"/",NULL,MS_REC|MS_SLAVE,NULL)){perror("guest namespace isolate");return 1;}
    struct sock_filter code[]={
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,arch)),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,AUDIT_ARCH_AARCH64,1,0),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,__NR_setns,0,1),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EPERM),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)};
    struct sock_fprog filter={sizeof(code)/sizeof(code[0]),code};
    if(prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0)||prctl(PR_SET_SECCOMP,SECCOMP_MODE_FILTER,&filter)){perror("guest namespace guard");return 1;}
    execv(argv[0],argv);perror("exec");return 1;
}
/* Evict a stale host-registered service (e.g. host vectord's "serial") from the
 * shared servicemanager without unpausing or touching the host process: replace
 * the entry with a throwaway local binder via IServiceManager::addService and
 * immediately close /dev/binder so ServiceManager::binderDied() erases it. */
static int clear_service(const char *name) {
    size_t nlen=strlen(name);
    if(!nlen||nlen>127)return 1;
    for(size_t i=0;i<nlen;i++){
        char c=name[i];
        if(!((c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='_'||c=='-'||c=='.'||c=='/'))return 1;
    }
    int fd=open("/dev/binder",O_RDWR|O_CLOEXEC);
    if(fd<0)return 1;
    size_t map_sz=128*1024;
    void *mapped=mmap(NULL,map_sz,PROT_READ,MAP_PRIVATE,fd,0);
    if(mapped==MAP_FAILED){close(fd);return 1;}
    uint8_t data[512];
    size_t pos=0;
    /* writeInterfaceToken("android.os.IServiceManager") */
    uint32_t u32;
    u32=0;memcpy(data+pos,&u32,4);pos+=4;            /* strict_mode */
    u32=0xffffffffu;memcpy(data+pos,&u32,4);pos+=4;  /* work_source_uid */
    u32=0x53595354u;memcpy(data+pos,&u32,4);pos+=4;  /* 'SYST' header */
    static const char ism[]="android.os.IServiceManager";
    u32=(uint32_t)(sizeof(ism)-1);memcpy(data+pos,&u32,4);pos+=4;
    for(size_t i=0;i<sizeof(ism);i++){uint16_t ch=(uint8_t)ism[i];memcpy(data+pos,&ch,2);pos+=2;}
    while(pos&3)data[pos++]=0;
    /* writeUtf8AsUtf16(name) */
    u32=(uint32_t)nlen;memcpy(data+pos,&u32,4);pos+=4;
    for(size_t i=0;i<=nlen;i++){uint16_t ch=(uint8_t)name[i];memcpy(data+pos,&ch,2);pos+=2;}
    while(pos&3)data[pos++]=0;
    /* writeStrongBinder(local_binder) */
    binder_size_t obj_off=pos;
    struct flat_binder_object obj;
    memset(&obj,0,sizeof(obj));
    obj.hdr.type=BINDER_TYPE_BINDER;
    obj.flags=0x7f|FLAT_BINDER_FLAG_ACCEPTS_FDS;
    obj.binder=(binder_uintptr_t)0x1000;
    obj.cookie=(binder_uintptr_t)0x1000;
    memcpy(data+pos,&obj,sizeof(obj));pos+=sizeof(obj);
    u32=0x0cu;memcpy(data+pos,&u32,4);pos+=4;        /* Stability::SYSTEM */
    u32=0;memcpy(data+pos,&u32,4);pos+=4;            /* allowIsolated=false */
    u32=8;memcpy(data+pos,&u32,4);pos+=4;            /* DUMP_FLAG_PRIORITY_DEFAULT */
    /* Try A14/A15 AP3A (3), A16-A18 (5), and A15 QPR1/2 (4) addService slots. */
    static const uint32_t codes[]={3,5,4};
    int cleared=0;
    for(size_t ci=0;ci<3&&!cleared;ci++){
        struct { uint32_t cmd; struct binder_transaction_data tr; } __attribute__((packed)) tx;
        memset(&tx,0,sizeof(tx));
        tx.cmd=BC_TRANSACTION;
        tx.tr.target.handle=0;
        tx.tr.code=codes[ci];
        tx.tr.flags=0;
        tx.tr.data_size=pos;
        tx.tr.offsets_size=sizeof(obj_off);
        tx.tr.data.ptr.buffer=(binder_uintptr_t)data;
        tx.tr.data.ptr.offsets=(binder_uintptr_t)&obj_off;
        uint8_t rbuf[512];
        struct binder_write_read bwr;
        memset(&bwr,0,sizeof(bwr));
        bwr.write_size=sizeof(tx);
        bwr.write_buffer=(binder_uintptr_t)&tx;
        bwr.read_size=sizeof(rbuf);
        bwr.read_buffer=(binder_uintptr_t)rbuf;
        int done=0;
        for(int iter=0;iter<8&&!done;iter++){
            if(ioctl(fd,BINDER_WRITE_READ,&bwr)<0)break;
            size_t rpos=0;
            while(rpos+4<=(size_t)bwr.read_consumed){
                uint32_t rcmd;memcpy(&rcmd,rbuf+rpos,4);rpos+=4;
                if(rcmd==BR_NOOP||rcmd==BR_TRANSACTION_COMPLETE||rcmd==BR_SPAWN_LOOPER){
                    continue;
                }else if(rcmd==BR_INCREFS||rcmd==BR_ACQUIRE||rcmd==BR_RELEASE||rcmd==BR_DECREFS){
                    rpos+=sizeof(struct binder_ptr_cookie);
                }else if(rcmd==BR_DEAD_BINDER||rcmd==BR_CLEAR_DEATH_NOTIFICATION_DONE){
                    rpos+=sizeof(binder_uintptr_t);
                }else if(rcmd==BR_ERROR){
                    rpos+=4;done=1;break;
                }else if(rcmd==BR_FAILED_REPLY||rcmd==BR_DEAD_REPLY){
                    done=1;break;
                }else if(rcmd==BR_REPLY){
                    if(rpos+sizeof(struct binder_transaction_data)>(size_t)bwr.read_consumed){done=1;break;}
                    struct binder_transaction_data rtr;
                    memcpy(&rtr,rbuf+rpos,sizeof(rtr));
                    rpos+=sizeof(rtr);
                    int32_t st=-1;
                    if(rtr.data_size>=4&&rtr.data.ptr.buffer)memcpy(&st,(const void*)(uintptr_t)rtr.data.ptr.buffer,4);
                    if(rtr.data.ptr.buffer){
                        struct { uint32_t cmd; binder_uintptr_t ptr; } __attribute__((packed)) fb={BC_FREE_BUFFER,rtr.data.ptr.buffer};
                        struct binder_write_read fbw;memset(&fbw,0,sizeof(fbw));
                        fbw.write_size=sizeof(fb);fbw.write_buffer=(binder_uintptr_t)&fb;
                        (void)ioctl(fd,BINDER_WRITE_READ,&fbw);
                    }
                    if(st==0)cleared=1;
                    done=1;break;
                }else{
                    done=1;break;
                }
            }
            memset(&bwr,0,sizeof(bwr));
            bwr.read_size=sizeof(rbuf);
            bwr.read_buffer=(binder_uintptr_t)rbuf;
        }
    }
    munmap(mapped,map_sz);
    close(fd);
    if(cleared)usleep(20000);
    return cleared?0:1;
}

/* Catch only our child's app_process exec, never seize host init or scan PIDs. */
static int launch(void) {
    pid_t pid=fork();if(pid<0)return 1;
    if(!pid){if(ptrace(PTRACE_TRACEME,0,0,0))_exit(126);execl("/data/zygote_exec","zygote_exec",NULL);_exit(127);}
    int w;char path[64],exe[512];snprintf(path,sizeof(path),"/proc/%d/exe",pid);
    for(int i=0;i<8;i++){
        if(waitpid(pid,&w,0)!=pid||!WIFSTOPPED(w))return 1;
        ssize_t n=readlink(path,exe,sizeof(exe)-1);if(n<0)return 1;exe[n]=0;
        if(strstr(exe,"/app_process64")){
            /* At an exec-event stop, DETACH's signal argument need not be
             * delivered. Queue a real SIGSTOP, detach without injecting a
             * signal, and confirm a group-stop before the tracer handoff. */
            if(kill(pid,SIGSTOP)||ptrace(PTRACE_DETACH,pid,0,0))return 1;
            pid_t stopped;
            do { stopped=waitpid(pid,&w,WUNTRACED); } while(stopped<0&&errno==EINTR);
            if(stopped!=pid||!WIFSTOPPED(w)||WSTOPSIG(w)!=SIGSTOP){kill(pid,SIGKILL);waitpid(pid,NULL,0);return 1;}
            char number[24];snprintf(number,sizeof(number),"%d",pid);
            const char *ptracer=!access(STATE_BASE "/bin/zygisk-ptrace64",X_OK)?STATE_BASE "/bin/zygisk-ptrace64":BASE "/bin/zygisk-ptrace64";
            const char *proof_path=!access(STATE_BASE "/run",W_OK)?STATE_BASE "/run/injection.pid":BASE "/run/injection.pid";
            pid_t injector=fork();if(!injector){execl(ptracer,"zygisk-ptrace64","trace",number,"--spawn",NULL);_exit(127);}
            if(injector<0)return 1;int result;while(waitpid(injector,&result,0)<0&&errno==EINTR){}
            if(!WIFEXITED(result)||WEXITSTATUS(result)){kill(pid,SIGKILL);waitpid(pid,NULL,0);fprintf(stderr,"OneOS: guest injection failed; boot aborted\n");return 1;}
            FILE *proof=fopen(proof_path,"we");
            if(proof){fprintf(proof,"%d\n",pid);fclose(proof);}
            kill(pid,SIGCONT);while(waitpid(pid,&w,0)<0&&errno==EINTR){}
            unlink(proof_path);return WIFEXITED(w)?WEXITSTATUS(w):1;
        }
        if(ptrace(PTRACE_SETOPTIONS,pid,0,(void*)(long)PTRACE_O_TRACEEXEC)||ptrace(PTRACE_CONT,pid,0,0))return 1;
    }
    kill(pid,SIGKILL);waitpid(pid,NULL,0);return 1;
}
int main(int argc,char **argv) {
    signal(SIGPIPE,SIG_IGN);
    if(argc==2&&!strcmp(argv[1],"--daemon")){
        if(getuid()!=0)return 1;umask(077);(void)mkdir(RUN_DIR,0711);(void)chmod(RUN_DIR,0711);unlink(SOCK);
        int s=socket(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0);struct sockaddr_un a={.sun_family=AF_UNIX};strcpy(a.sun_path,SOCK);
        if(s<0||bind(s,(struct sockaddr*)&a,sizeof(a))||chmod(SOCK,0666)||listen(s,16)){perror("guest root daemon");return 1;}
        signal(SIGCHLD,reap);serve(s);return 0;
    }
    if(argc==3&&!strcmp(argv[1],"--unpack"))return unpack(argv[2]);
    if(argc==2&&!strcmp(argv[1],"--host-audit"))return host_audit();
    if(argc>=3&&!strcmp(argv[1],"--root-ns"))return getuid()?1:enter_root_ns(argv+2);
    if(argc>=3&&!strcmp(argv[1],"--guard-exec"))return getuid()?1:guard_exec(argv+2);
    if(argc==3&&!strcmp(argv[1],"--clear-service"))return getuid()?1:clear_service(argv[2]);
    if(argc==2&&!strcmp(argv[1],"--launch"))return getuid()?1:launch();
    if(argc==2&&!strcmp(argv[1],"--oneos-info"))return client(INFO,"");
    if(argc==2&&!strcmp(argv[1],"--oneos-list"))return client(LIST,"");
    if(argc==3&&!strcmp(argv[1],"--oneos-grant"))return client(GRANT,argv[2]);
    if(argc==3&&!strcmp(argv[1],"--oneos-revoke"))return client(REVOKE,argv[2]);
    if(argc==2&&(!strcmp(argv[1],"-v")||!strcmp(argv[1],"--version"))){puts("OneOS guest root prototype 1");return 0;}
    if(argc==2&&!strcmp(argv[1],"-V")){puts("1");return 0;}
    if(argc>=2&&(!strcmp(argv[1],"-mm")||!strcmp(argv[1],"-M")||!strcmp(argv[1],"--mount-master"))){argc--;argv++;}
    if(argc==1)return client(RUN,"");
    if(argc==3&&!strcmp(argv[1],"-c"))return client(RUN,argv[2]);
    if(argc==4&&(!strcmp(argv[1],"0")||!strcmp(argv[1],"root"))&&!strcmp(argv[2],"-c"))return client(RUN,argv[3]);
    fprintf(stderr,"Usage: su [-c command] | --oneos-list | --oneos-grant package | --oneos-revoke package\n");return 2;
}
