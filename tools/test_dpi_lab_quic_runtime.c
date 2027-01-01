/* The Python runner inserts the actual production runtime at the marker.
 * Only platform APIs are mocked; no production function is reimplemented. */
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdatomic.h>
#include <errno.h>
#include <time.h>
#include "Files/Headers/YMDPILabConfig.h"
#ifdef _WIN32
typedef intptr_t ssize_t;
#endif
typedef unsigned int socklen_t;
typedef uint8_t sa_family_t;
typedef uintptr_t vm_size_t, vm_address_t;
typedef int pthread_mutex_t;
#define PTHREAD_MUTEX_INITIALIZER 0
#define KERN_SUCCESS 0
#define SOL_SOCKET 0xffff
#define SO_TYPE 0x1008
#define SOCK_DGRAM 2
#define SOCK_STREAM 1
#define AF_INET 2
#define AF_INET6 30
#define IPPROTO_IP 0
#define IPPROTO_IPV6 41
#define IP_TTL 4
#define IP_PKTINFO 26
#define IPV6_UNICAST_HOPS 4
#define IPV6_HOPLIMIT 47
#define MSG_DONTWAIT 0x80
#define MSG_NOSIGNAL 0x80000
#define MSG_OOB 1
#define F_GETFL 3
#define F_SETFD 2
#define FD_CLOEXEC 1
#define F_DUPFD_CLOEXEC 67
#define O_NONBLOCK 4
#define EV_ADD 1
#define EV_DELETE 2
#define EV_DISABLE 8
#define EV_RECEIPT 64
#define EV_ERROR 0x4000
#define EVFILT_WRITE (-2)
#define SHUT_RDWR 2
#define RTLD_DEFAULT ((void *)0)
struct sockaddr { uint8_t sa_len, sa_family; uint8_t data[14]; };
struct sockaddr_storage { uint8_t ss_len, ss_family; uint8_t data[126]; };
struct sockaddr_in { uint8_t sin_len,sin_family; uint16_t sin_port; uint32_t address; uint8_t sin_zero[8]; };
struct sockaddr_in6 { uint8_t sin6_len,sin6_family; uint16_t sin6_port; uint32_t flow; uint8_t address[16]; uint32_t scope; };
struct iovec { void *iov_base; size_t iov_len; };
struct msghdr { void *msg_name; socklen_t msg_namelen; struct iovec *msg_iov; int msg_iovlen; void *msg_control; socklen_t msg_controllen; int msg_flags; };
struct cmsghdr { socklen_t cmsg_len; int cmsg_level,cmsg_type; };
#define CMSG_LEN(n) (sizeof(struct cmsghdr)+(n))
#define CMSG_FIRSTHDR(m) ((m)->msg_controllen>=sizeof(struct cmsghdr)?(struct cmsghdr *)(m)->msg_control:NULL)
static struct cmsghdr *mockNextCMSG(const struct msghdr *m,const struct cmsghdr *c) {
    size_t advance=(c->cmsg_len+3)&~(size_t)3;
    size_t offset=(size_t)((const uint8_t *)c-(const uint8_t *)m->msg_control);
    if(advance>m->msg_controllen-offset||m->msg_controllen-offset-advance<sizeof(*c))return NULL;
    return (struct cmsghdr *)((uint8_t *)m->msg_control+offset+advance);
}
#define CMSG_NXTHDR(m,c) mockNextCMSG((m),(c))
struct kevent { uintptr_t ident; int16_t filter; uint16_t flags; intptr_t data; };
#define EV_SET(e,i,f,fl,ff,d,u) do { (e)->ident=(i);(e)->filter=(f);(e)->flags=(fl);(e)->data=(d); } while(0)
static unsigned checks;
#define CHECK(x) do { ++checks; if(!(x)) { fprintf(stderr,"QUIC runtime fail %s:%d: %s\n",__FILE__,__LINE__,#x);abort(); } } while(0)
static unsigned probes,copies,locks,unlocks,realCalls,decoyCalls,ttlGets,ttlSets,stableCloses,shutdowns,pauses;
static int fakeType,fakeFamily,fakePort,fakeTTL,fakeOriginalTTL,fakeFlags,fakeGetError,fakeSetLowError,fakeRestoreError;
static int fakeVerifyError,fakeVerifyMismatch,fakeDupError,fakeGuardError,fakeKqueueError,fakeSymbolError,fakeFDSetError;
static int fakeDecoyError,fakeShutdown,fakeRealErrno,fakeRealEntryErrno,fakeRealFD,fakeRealFlags;
static ssize_t fakeRealResult;
static bool guards[1024];
static const void *faultPointer,*lastRealPointer,*lastRealAddress,*lastControl;
static size_t lastRealLength; static socklen_t lastRealAddressLength;
static uint16_t htons(uint16_t v){return (uint16_t)((v<<8)|(v>>8));}
static int mach_task_self(void){return 0;}
static int vm_read_overwrite(int task,vm_address_t input,vm_size_t length,vm_address_t output,vm_size_t *actual){
    (void)task;++copies;errno=ERANGE;
    if((const void *)input==faultPointer){*actual=0;return 1;}
    memcpy((void *)output,(const void *)input,length);*actual=length;return 0;
}
static int pthread_mutex_lock(pthread_mutex_t *m){CHECK(!*m);*m=1;++locks;errno=EBUSY;return 0;}
static int pthread_mutex_unlock(pthread_mutex_t *m){CHECK(*m==1);*m=0;++unlocks;errno=ENOTTY;return 0;}
static int fcntl(int fd,int command,...){
    (void)fd;errno=EIO;
    if(command==F_GETFL)return fakeFlags;
    if(command==F_DUPFD_CLOEXEC){if(fakeDupError){errno=fakeDupError;return -1;}return 107;}
    if(command==F_SETFD){if(fakeFDSetError){errno=fakeFDSetError;return -1;}return 0;}
    abort();
}
static int getpeername(int fd,struct sockaddr *out,socklen_t *length){
    (void)fd;++probes;memset(out,0,*length);out->sa_family=(uint8_t)fakeFamily;
    if(fakeFamily==AF_INET){((struct sockaddr_in *)out)->sin_port=htons((uint16_t)fakePort);*length=sizeof(struct sockaddr_in);}
    else {((struct sockaddr_in6 *)out)->sin6_port=htons((uint16_t)fakePort);*length=sizeof(struct sockaddr_in6);}
    errno=EACCES;return 0;
}
static int getsockopt(int fd,int level,int option,void *out,socklen_t *length){
    ++probes;
    if(level==SOL_SOCKET&&option==SO_TYPE){memcpy(out,&fakeType,sizeof(int));*length=sizeof(int);errno=ENOTTY;return 0;}
    CHECK(fd==107);CHECK((level==IPPROTO_IP&&option==IP_TTL)||(level==IPPROTO_IPV6&&option==IPV6_UNICAST_HOPS));
    ++ttlGets;
    if(ttlGets==1&&fakeGetError){errno=fakeGetError;return -1;}
    if(ttlGets>1&&fakeVerifyError){errno=fakeVerifyError;return -1;}
    int value=fakeTTL;if(ttlGets>1&&fakeVerifyMismatch)value=99;
    memcpy(out,&value,sizeof(int));*length=sizeof(int);return 0;
}
static int setsockopt(int fd,int level,int option,const void *value,socklen_t length){
    CHECK(fd==107);CHECK((level==IPPROTO_IP&&option==IP_TTL)||(level==IPPROTO_IPV6&&option==IPV6_UNICAST_HOPS));CHECK(length==sizeof(int));
    ++ttlSets;
    if(ttlSets==1&&fakeSetLowError){errno=fakeSetLowError;return -1;}
    if(ttlSets>1&&fakeRestoreError){errno=fakeRestoreError;return -1;}
    fakeTTL=*(const int *)value;return 0;
}
static int close(int fd){if(fd==107)++stableCloses;return 0;}
static int shutdown(int fd,int how){CHECK(fd==107);CHECK(how==SHUT_RDWR);++shutdowns;fakeShutdown=1;return 0;}
static int kqueue(void){if(fakeKqueueError){errno=fakeKqueueError;return -1;}return 200;}
static int kevent(int fd,const struct kevent *change,int n,struct kevent *receipt,int m,const struct timespec *timeout){
    (void)timeout;CHECK(fd==200);CHECK(n==1&&m==1);*receipt=*change;receipt->flags=EV_ERROR;
    if(fakeGuardError){receipt->data=fakeGuardError;return 1;}
    CHECK(change->ident<1024);bool *exists=&guards[change->ident];
    if(change->flags&EV_ADD){*exists=true;receipt->data=0;}
    else if(change->flags&EV_DELETE){receipt->data=*exists?0:ENOENT;*exists=false;}
    else receipt->data=*exists?0:ENOENT;
    return 1;
}
static void arc4random_buf(void *out,size_t length){memset(out,0x53,length);}
static int nanosleep(const struct timespec *pause,struct timespec *remaining){
    (void)remaining;CHECK(pause->tv_sec==0&&pause->tv_nsec<=10000000);++pauses;errno=EINTR;return -1;
}
static ssize_t mockSendto(int fd,const void *bytes,size_t length,int flags,const struct sockaddr *address,socklen_t addressLength){
    if(fd==107){CHECK(locks==unlocks+1);CHECK(length==1200);CHECK(flags&MSG_DONTWAIT);CHECK(fakeTTL==2);CHECK(address!=NULL);++decoyCalls;
        if(fakeDecoyError){errno=fakeDecoyError;return -1;}return (ssize_t)length;}
    CHECK(fd==7);++realCalls;fakeRealEntryErrno=errno;fakeRealFD=fd;fakeRealFlags=flags;
    lastRealPointer=bytes;lastRealLength=length;lastRealAddress=address;lastRealAddressLength=addressLength;
    CHECK(fakeShutdown||fakeTTL==fakeOriginalTTL);errno=fakeRealErrno;
    return fakeRealResult==-2?(ssize_t)length:fakeRealResult;
}
static ssize_t mockSendmsg(int fd,const struct msghdr *message,int flags){
    size_t length=0;for(int i=0;i<message->msg_iovlen;++i)length+=message->msg_iov[i].iov_len;
    lastControl=message->msg_control;
    if(fd==107){CHECK(message->msg_iovlen==1);return mockSendto(fd,message->msg_iov[0].iov_base,length,flags,message->msg_name?message->msg_name:(void *)"connected",message->msg_namelen);}
    ssize_t result=mockSendto(fd,message,length,flags,message->msg_name,message->msg_namelen);
    lastRealPointer=message;return result;
}
static void *dlsym(void *library,const char *name){
    (void)library;if(fakeSymbolError)return NULL;
    if(!strcmp(name,"sendto"))return (void *)mockSendto;
    if(!strcmp(name,"sendmsg"))return (void *)mockSendmsg;abort();
}

/* DPI_QUIC_PRODUCTION_RUNTIME */

static void resetRuntime(void){
    CHECK(locks==unlocks);checks+=0;
    probes=copies=locks=unlocks=realCalls=decoyCalls=ttlGets=ttlSets=stableCloses=shutdowns=pauses=0;
    fakeType=SOCK_DGRAM;fakeFamily=AF_INET;fakePort=443;fakeTTL=fakeOriginalTTL=61;fakeFlags=O_NONBLOCK;
    fakeGetError=fakeSetLowError=fakeRestoreError=fakeVerifyError=fakeVerifyMismatch=fakeDupError=fakeGuardError=0;
    fakeKqueueError=fakeSymbolError=fakeFDSetError=fakeDecoyError=fakeShutdown=0;fakeRealErrno=117;fakeRealResult=-2;
    faultPointer=NULL;lastRealPointer=lastRealAddress=lastControl=NULL;
    memset(ymDPIQCache,0,sizeof(ymDPIQCache));memset(guards,0,sizeof(guards));ymDPIQCacheNext=0;
    ymDPIQConfig=YMDPILabConfigPreset(5);ymDPIQConfig.udpRepeat=2;ymDPIQConfig.udpPauseMs=2;
    ymDPIQGuardQueue=200;ymDPIQRealSendto=mockSendto;ymDPIQRealSendmsg=mockSendmsg;
    atomic_store(&ymDPIQEnabled,true);atomic_store(&ymDPIQSeen,0);atomic_store(&ymDPIQMatched,0);atomic_store(&ymDPIQDecoys,0);
    atomic_store(&ymDPIQSendErrors,0);atomic_store(&ymDPIQTTLSetOK,0);atomic_store(&ymDPIQRestoreOK,0);atomic_store(&ymDPIQRestoreFail,0);
    atomic_store(&ymDPIQTTLSetErrno,0);atomic_store(&ymDPIQRestoreErrno,0);atomic_store(&ymDPIQTTLGetErrno,0);atomic_store(&ymDPIQGuardErrno,0);
    atomic_store(&ymDPIQAncillarySkipped,0);errno=EDOM;
}
static size_t initialPacket(uint8_t packet[1200]){
    memset(packet,0,1200);packet[0]=0xc0;packet[4]=1;packet[5]=8;
    for(unsigned i=0;i<8;++i)packet[6+i]=(uint8_t)(i+1);
    packet[16]=0x44;packet[17]=0x9e;return 1200;
}
static void checkOriginal(ssize_t result,ssize_t expected,const void *pointer,int flags){
    CHECK(result==expected);CHECK(realCalls==1);CHECK(lastRealPointer==pointer);CHECK(fakeRealFD==7);
    CHECK(fakeRealFlags==flags);CHECK(fakeRealEntryErrno==EDOM);CHECK(errno==fakeRealErrno);CHECK(locks==unlocks);
}
EX unsigned runtime_tests(void){
    uint8_t packet[1200];size_t length=initialPacket(packet);
    for(int kind=0;kind<2;++kind)for(int family=AF_INET;family<=AF_INET6;family+=AF_INET6-AF_INET){
        resetRuntime();fakeFamily=family;
        struct iovec vectors[2]={{packet,13},{packet+13,length-13}};
        struct msghdr message={0};message.msg_iov=vectors;message.msg_iovlen=2;
        ssize_t result=kind?YMDPILabUDPSendmsg(7,&message,MSG_DONTWAIT):YMDPILabUDPSendto(7,packet,length,MSG_DONTWAIT,NULL,0);
        checkOriginal(result,(ssize_t)length,kind?(void *)&message:packet,MSG_DONTWAIT);
        CHECK(decoyCalls==2);CHECK(ttlSets==2&&ttlGets==2);CHECK(stableCloses==1);CHECK(fakeTTL==61);CHECK(pauses==1);
        CHECK(atomic_load(&ymDPIQSeen)==1&&atomic_load(&ymDPIQMatched)==1&&atomic_load(&ymDPIQDecoys)==2);
        CHECK(atomic_load(&ymDPIQRestoreOK)==1);
        errno=EDOM;realCalls=0;
        result=kind?YMDPILabUDPSendmsg(7,&message,0):YMDPILabUDPSendto(7,packet,length,0,NULL,0);
        checkOriginal(result,(ssize_t)length,kind?(void *)&message:packet,0);CHECK(decoyCalls==2);
        guards[7]=false; /* external close + fd reuse removes knote */
        errno=EDOM;realCalls=0;
        result=kind?YMDPILabUDPSendmsg(7,&message,0):YMDPILabUDPSendto(7,packet,length,0,NULL,0);
        checkOriginal(result,(ssize_t)length,kind?(void *)&message:packet,0);CHECK(decoyCalls==4);
    }
    for(int errorCase=0;errorCase<10;++errorCase){
        resetRuntime();
        switch(errorCase){
            case 0:fakeGetError=EACCES;break;case 1:fakeSetLowError=EPERM;break;
            case 2:fakeRestoreError=EINVAL;break;case 3:fakeVerifyError=EIO;break;
            case 4:fakeVerifyMismatch=1;break;case 5:fakeDupError=EMFILE;break;
            case 6:fakeGuardError=ENOMEM;break;case 7:fakeDecoyError=EAGAIN;break;
            case 8:fakeDecoyError=EINTR;break;case 9:fakeDecoyError=EPIPE;break;
        }
        for(int resultCase=0;resultCase<4;++resultCase){
            /* Reset descriptor cache so every branch really re-executes TTL. */
            memset(ymDPIQCache,0,sizeof(ymDPIQCache));ttlGets=ttlSets=0;realCalls=0;fakeTTL=61;
            fakeRealResult=resultCase? -1:3;fakeRealErrno=resultCase==1?EAGAIN:resultCase==2?EINTR:resultCase==3?EPIPE:117;errno=EDOM;
            ssize_t result=YMDPILabUDPSendto(7,packet,length,0,NULL,0);
            checkOriginal(result,fakeRealResult,packet,0);
            if(errorCase==0)CHECK(ttlGets==1&&ttlSets==0);
            if(errorCase==1)CHECK(ttlSets==2&&fakeTTL==61);
            if(errorCase>=2&&errorCase<=4){CHECK(shutdowns>0);CHECK(atomic_load(&ymDPIQRestoreFail)>0);}
            else CHECK(fakeTTL==61);
        }
    }
    /* Exact Off bypass: no socket probe, copy, lock or cache work. */
    resetRuntime();atomic_store(&ymDPIQEnabled,false);
    checkOriginal(YMDPILabUDPSendto(7,packet,length,0,NULL,0),(ssize_t)length,packet,0);
    CHECK(probes==0&&copies==0&&locks==0&&ttlSets==0);
    struct iovec vector={packet,length};struct msghdr msg={0};msg.msg_iov=&vector;msg.msg_iovlen=1;
    realCalls=0;errno=EDOM;checkOriginal(YMDPILabUDPSendmsg(7,&msg,0),(ssize_t)length,&msg,0);
    CHECK(probes==0&&copies==0&&locks==0);
    for(int bypass=0;bypass<6;++bypass){
        resetRuntime();
        switch(bypass){case 0:fakeType=SOCK_STREAM;break;case 1:fakePort=53;break;
            case 2:fakePort=3478;break;case 3:fakeFlags=0;break;case 4:fakeFlags=-1;break;
            case 5:faultPointer=packet;break;}
        checkOriginal(YMDPILabUDPSendto(7,packet,length,0,NULL,0),(ssize_t)length,packet,0);
        CHECK(decoyCalls==0&&ttlSets==0);
    }
    resetRuntime();struct sockaddr_in address={0};address.sin_family=AF_INET;address.sin_port=htons(443);
    checkOriginal(YMDPILabUDPSendto(7,packet,length,0,(void *)&address,sizeof(address)),(ssize_t)length,packet,0);
    CHECK(lastRealAddress==&address&&lastRealAddressLength==sizeof(address)&&decoyCalls==2);
    /* Ancillary interface selection is forwarded, per-packet TTL is bypassed. */
    for(int ancillary=0;ancillary<5;++ancillary){
        resetRuntime();struct cmsghdr control={sizeof(control),IPPROTO_IP,ancillary?IP_TTL:IP_PKTINFO};
        msg.msg_control=&control;msg.msg_controllen=sizeof(control);
        if(ancillary==2)control.cmsg_len=1;
        if(ancillary==3){control.cmsg_level=IPPROTO_IPV6;control.cmsg_type=IPV6_HOPLIMIT;}
        if(ancillary==4)msg.msg_controllen=sizeof(control)-1;
        checkOriginal(YMDPILabUDPSendmsg(7,&msg,0),(ssize_t)length,&msg,0);
        CHECK(lastControl==&control);CHECK(decoyCalls==(ancillary?0U:2U));
        if(ancillary)CHECK(atomic_load(&ymDPIQAncillarySkipped)==1);
    }
    for(int startup=0;startup<5;++startup){
        resetRuntime();atomic_store(&ymDPIQEnabled,false);
        if(startup==0)ymDPIQConfig.udpMode=0;
        if(startup==1)fakeKqueueError=EMFILE;
        if(startup==2)fakeSymbolError=1;
        if(startup==3)fakeFDSetError=EINVAL;
        bool result=YMDPILabQUICStart(ymDPIQConfig);CHECK(result==(startup==4));
        YMDPILabQUICStop();CHECK(!atomic_load(&ymDPIQEnabled)&&ymDPIQGuardQueue==-1);
        CHECK(locks==unlocks);
    }
    return checks;
}
