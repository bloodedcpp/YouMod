#!/usr/bin/env python3
"""Test the actual production loopback runtime with socket/kqueue mocks.

Connect/Accept/Service/WriteUp/Start/Stop are compiled from the header itself.
No Darwin ABI, real packet boundaries or radio TTL behavior is established.
"""
import argparse
from pathlib import Path
import re
import subprocess
import tempfile
from test_a13_main_rebinder import find_compiler

ROOT = Path(__file__).resolve().parents[1]
PLATFORM = r'''
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdatomic.h>
#include <errno.h>
#include <limits.h>
#include <time.h>
typedef int64_t ssize_t;
typedef unsigned int socklen_t;
typedef uintptr_t vm_address_t,vm_size_t,vm_offset_t;
typedef unsigned int mach_msg_type_number_t;
typedef int os_unfair_lock;
typedef uintptr_t pthread_t;
#define OS_UNFAIR_LOCK_INIT 0
#define KERN_SUCCESS 0
#define CLOCK_MONOTONIC 6
#define INET6_ADDRSTRLEN 46
#define AF_INET 2
#define AF_INET6 30
#define SOCK_STREAM 1
#define SOCK_DGRAM 2
#define IPPROTO_TCP 6
#define IPPROTO_IP 0
#define IPPROTO_IPV6 41
#define IP_TTL 4
#define IPV6_UNICAST_HOPS 4
#define IP_BOUND_IF 25
#define IPV6_BOUND_IF 125
#define IPV6_V6ONLY 27
#define TCP_NODELAY 1
#define SOL_SOCKET 0xffff
#define SO_TYPE 0x1008
#define SO_ERROR 0x1007
#define SO_NOSIGPIPE 0x1022
#define F_GETFL 3
#define F_SETFL 4
#define F_SETFD 2
#define FD_CLOEXEC 1
#define O_NONBLOCK 4
#define SHUT_WR 1
#define RTLD_DEFAULT ((void*)-2)
#define INADDR_ANY 0u
#define INADDR_LOOPBACK 0x7f000001u
#define EVFILT_READ -1
#define EVFILT_WRITE -2
#define EVFILT_USER -10
#define EV_ADD 1
#define EV_ENABLE 4
#define EV_DISABLE 8
#define EV_CLEAR 32
#define NOTE_TRIGGER 0x1000000
struct in_addr { uint32_t s_addr; };
struct in6_addr { uint8_t s6_addr[16]; };
struct sockaddr { uint8_t sa_len,sa_family; uint8_t rest[14]; };
struct sockaddr_in { uint8_t sin_len,sin_family; uint16_t sin_port; struct in_addr sin_addr; uint8_t zero[8]; };
struct sockaddr_in6 { uint8_t sin6_len,sin6_family; uint16_t sin6_port; uint32_t flow; struct in6_addr sin6_addr; uint32_t scope; };
struct sockaddr_storage { uint8_t ss_len,ss_family; uint8_t rest[126]; };
static const struct in6_addr in6addr_loopback = {{0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1}};
static bool isUnspecified(const struct in6_addr *a) { static const uint8_t zero[16]={0};return !memcmp(a,zero,16); }
#define IN6_IS_ADDR_UNSPECIFIED(a) isUnspecified(a)
#define IN6_IS_ADDR_LOOPBACK(a) (!memcmp((a),&in6addr_loopback,16))
static bool isMapped(const struct in6_addr*a){static const uint8_t prefix[12]={0,0,0,0,0,0,0,0,0,0,255,255};return !memcmp(a,prefix,12);}
#define IN6_IS_ADDR_V4MAPPED(a) isMapped(a)
struct kevent { uintptr_t ident; int16_t filter; uint16_t flags; uint32_t fflags; intptr_t data; void *udata; };
#define EV_SET(k,id,f,fl,ff,d,u) (*(k)=(struct kevent){id,f,fl,ff,d,u})
static uint16_t htons(uint16_t x){return (uint16_t)((x<<8)|(x>>8));}
static uint32_t htonl(uint32_t x){return (x>>24)|((x>>8)&0xff00)|((x<<8)&0xff0000)|(x<<24);}
typedef struct {
 int type,ttl,bound,soError;bool connected,closed,nosig;
 struct sockaddr_storage local,peer;
 uint8_t received[140000],sent[280000];size_t receiveLength,receiveOffset,sentLength;bool eof;
 int sendError;ssize_t sendMaximum;int recvError;bool readEnabled,writeEnabled;
} MockFD;
static MockFD mf[1024];
static int nextFD=100,queries,connectCalls,closeCalls,sendCalls,recvCalls,bindCalls,nosigCalls,shutdownCalls;
static int connectResult,connectError,bindFailFamily,ttlLowFail,ttlRestoreFail,ttlGetFail,nosigFail,watchFail;
static int acceptFD=-1,acceptFamily=AF_INET;static uint16_t acceptPort;
static int createFail,queueFail,threadFail,threadJoins;static uint64_t nowMs;
static void *(*threadMain)(void*);
static bool stopOnPoll;
static uint64_t lastWait;
static void mockPollHook(void);
static int lockDepth;
static void os_unfair_lock_lock(os_unfair_lock *l){(void)l;if(lockDepth++)abort();}
static void os_unfair_lock_unlock(os_unfair_lock *l){(void)l;if(--lockDepth)abort();}
static int clock_gettime(int clock,struct timespec*t){(void)clock;t->tv_sec=(time_t)(nowMs/1000);t->tv_nsec=(long)(nowMs%1000)*1000000;return 0;}
static int mach_task_self(void){return 1;}
static int vm_read_overwrite(int task,vm_address_t from,vm_size_t n,vm_address_t to,vm_size_t *copied){(void)task;if(!from||!to)return 1;memcpy((void*)to,(void*)from,n);*copied=n;return 0;}
static int vm_write(int task,vm_address_t to,vm_offset_t from,mach_msg_type_number_t n){(void)task;if(!from||!to)return 1;memcpy((void*)to,(void*)from,n);return 0;}
static int socket(int family,int type,int protocol){(void)protocol;if(createFail){errno=EMFILE;return -1;}int fd=nextFD++;mf[fd].type=type;mf[fd].ttl=57;mf[fd].sendMaximum=-1;mf[fd].local.ss_family=(uint8_t)family;return fd;}
static int fcntl(int fd,int cmd,...){(void)fd;(void)cmd;return 0;}
static int getsockopt(int fd,int level,int option,void *value,socklen_t *length){
 ++queries;if(fd<0||fd>=1024||mf[fd].closed){errno=EBADF;return -1;}
 int v=0;if(level==SOL_SOCKET&&option==SO_TYPE)v=mf[fd].type;
 else if(level==SOL_SOCKET&&option==SO_ERROR){v=mf[fd].soError;mf[fd].soError=0;}
 else if((level==IPPROTO_IP&&option==IP_BOUND_IF)||(level==IPPROTO_IPV6&&option==IPV6_BOUND_IF))v=mf[fd].bound;
 else if((level==IPPROTO_IP&&option==IP_TTL)||(level==IPPROTO_IPV6&&option==IPV6_UNICAST_HOPS)){if(ttlGetFail){errno=ENOPROTOOPT;return -1;}v=mf[fd].ttl;}
 memcpy(value,&v,sizeof(v));*length=sizeof(v);return 0;}
static int setsockopt(int fd,int level,int option,const void *value,socklen_t length){
 (void)length;int v=*(const int*)value;
 if(level==SOL_SOCKET&&option==SO_NOSIGPIPE){++nosigCalls;if(nosigFail){errno=ENOPROTOOPT;return -1;}mf[fd].nosig=true;}
 if((level==IPPROTO_IP&&option==IP_TTL)||(level==IPPROTO_IPV6&&option==IPV6_UNICAST_HOPS)){
 if((v<=8&&ttlLowFail)||(v>8&&ttlRestoreFail)){errno=EACCES;return -1;}mf[fd].ttl=v;}return 0;}
static int getsockname(int fd,struct sockaddr *out,socklen_t *length){
 ++queries;socklen_t n=mf[fd].local.ss_family==AF_INET?sizeof(struct sockaddr_in):sizeof(struct sockaddr_in6);
 if(*length<n)n=*length;memcpy(out,&mf[fd].local,n);*length=n;return 0;}
static int bind(int fd,const struct sockaddr *address,socklen_t length){++bindCalls;if(address->sa_family==bindFailFamily){errno=EADDRNOTAVAIL;return -1;}memcpy(&mf[fd].local,address,length);
 if(address->sa_family==AF_INET){struct sockaddr_in*a=(void*)&mf[fd].local;if(!a->sin_port)a->sin_port=htons((uint16_t)(40000+fd));}
 else {struct sockaddr_in6*a=(void*)&mf[fd].local;if(!a->sin6_port)a->sin6_port=htons((uint16_t)(40000+fd));}return 0;}
static int listen(int fd,int n){(void)fd;(void)n;return 0;}
static int mockConnect(int fd,const struct sockaddr*address,socklen_t length){++connectCalls;memcpy(&mf[fd].peer,address,length);mf[fd].connected=connectResult==0;errno=connectError;return connectResult;}
static int mockGetpeername(int fd,struct sockaddr *out,socklen_t *length){
 if(!mf[fd].connected){errno=ENOTCONN;return -1;}socklen_t actual=mf[fd].peer.ss_family==AF_INET?sizeof(struct sockaddr_in):sizeof(struct sockaddr_in6);
 socklen_t n=*length<actual?*length:actual;if(n)memcpy(out,&mf[fd].peer,n);*length=actual;return 0;}
static int mockClose(int fd){if(fd>=0&&fd<1024){mf[fd].closed=true;mf[fd].connected=false;}++closeCalls;errno=ENOTTY;return 0;}
static int accept(int listener,struct sockaddr*out,socklen_t *length){(void)listener;if(acceptFD<0){errno=EAGAIN;return -1;}int fd=acceptFD;acceptFD=-1;
 struct sockaddr_storage p={0};p.ss_family=(uint8_t)acceptFamily;
 if(acceptFamily==AF_INET){struct sockaddr_in*a=(void*)&p;a->sin_port=acceptPort;a->sin_addr.s_addr=htonl(INADDR_LOOPBACK);*length=sizeof(*a);}
 else {struct sockaddr_in6*a=(void*)&p;a->sin6_port=acceptPort;a->sin6_addr=in6addr_loopback;*length=sizeof(*a);}memcpy(out,&p,*length);return fd;}
static ssize_t send(int fd,const void*bytes,size_t length,int flags){(void)flags;++sendCalls;if(mf[fd].sendError){errno=mf[fd].sendError;return -1;}
 if(mf[fd].sendMaximum>=0&&(size_t)mf[fd].sendMaximum<length)length=(size_t)mf[fd].sendMaximum;
 if(length>sizeof(mf[fd].sent)-mf[fd].sentLength)abort();memcpy(mf[fd].sent+mf[fd].sentLength,bytes,length);mf[fd].sentLength+=length;errno=ENOTTY;return (ssize_t)length;}
static ssize_t recv(int fd,void*bytes,size_t length,int flags){(void)flags;++recvCalls;if(mf[fd].recvError){errno=mf[fd].recvError;return -1;}
 size_t n=mf[fd].receiveLength-mf[fd].receiveOffset;if(n>length)n=length;
 if(n){memcpy(bytes,mf[fd].received+mf[fd].receiveOffset,n);mf[fd].receiveOffset+=n;return (ssize_t)n;}
 if(mf[fd].eof)return 0;errno=EAGAIN;return -1;}
static int shutdown(int fd,int how){(void)fd;(void)how;++shutdownCalls;return 0;}
static int kqueue(void){if(queueFail){errno=EMFILE;return -1;}return 700;}
static int kevent(int q,const struct kevent*changes,int count,struct kevent*events,int capacity,const struct timespec*timeout){
 (void)q;(void)events;
 if(watchFail){errno=ENOMEM;return -1;}
 for(int i=0;i<count;++i)if(changes[i].ident<1024){
 bool enabled=(changes[i].flags&EV_ENABLE)!=0;
 if(changes[i].filter==EVFILT_READ)mf[changes[i].ident].readEnabled=enabled;
 if(changes[i].filter==EVFILT_WRITE)mf[changes[i].ident].writeEnabled=enabled;}
 if(!count&&capacity){lastWait=timeout?(uint64_t)timeout->tv_sec*1000+(uint64_t)timeout->tv_nsec/1000000:99999;if(stopOnPoll)mockPollHook();}return 0;}
static int pthread_create(pthread_t*t,const void*attr,void*(*fn)(void*),void*arg){(void)attr;(void)arg;if(threadFail)return EAGAIN;*t=77;threadMain=fn;return 0;}
static int pthread_join(pthread_t t,void**out){(void)t;(void)out;++threadJoins;if(threadMain)threadMain(NULL);threadMain=NULL;return 0;}
static const char*inet_ntop(int family,const void*source,char*out,socklen_t length){(void)family;(void)source;if(length>8)strcpy(out,"1.2.3.4");return out;}
static void*dlsym(void*handle,const char*name){(void)handle;if(!strcmp(name,"connect"))return(void*)mockConnect;if(!strcmp(name,"getpeername"))return(void*)mockGetpeername;if(!strcmp(name,"close")||!strcmp(name,"close$NOCANCEL"))return(void*)mockClose;return NULL;}
'''

TEST = r'''
static int checks;
#define CHECK(e) do{++checks;if(!(e)){fprintf(stderr,"line %d: %s errno=%d\n",__LINE__,#e,errno);return 1;}}while(0)
static void mockPollHook(void){atomic_store(&ymDPILabRunning,false);nowMs+=6000;}
static void reset(void){
 memset(mf,0,sizeof(mf));for(int i=0;i<1024;++i)mf[i].sendMaximum=-1;
 memset(ymDPILabTuples,0,sizeof(ymDPILabTuples));memset(ymDPILabSessions,0,sizeof(ymDPILabSessions));memset(ymDPILabOwnFDs,0,sizeof(ymDPILabOwnFDs));
 memset(ymDPILabConnections,0,sizeof(ymDPILabConnections));memset(ymDPILabLearned,0,sizeof(ymDPILabLearned));
 ymDPILabRealConnect=mockConnect;ymDPILabRealGetpeername=mockGetpeername;ymDPILabRealClose=ymDPILabRealCloseNoCancel=mockClose;
 atomic_store(&ymDPILabRunning,true);ymDPILabQueue=700;ymDPILabListener4=10;ymDPILabListener6=11;ymDPILabPort4=htons(50000);ymDPILabPort6=htons(50001);
 queries=connectCalls=closeCalls=sendCalls=recvCalls=bindCalls=nosigCalls=shutdownCalls=0;connectResult=connectError=0;
 bindFailFamily=ttlLowFail=ttlRestoreFail=ttlGetFail=nosigFail=watchFail=createFail=queueFail=threadFail=0;nextFD=100;acceptFD=-1;nowMs=1000;lockDepth=0;
 ymDPILabWorkerCreated=false;threadMain=NULL;threadJoins=0;stopOnPoll=false;lastWait=0;atomic_store(&ymDPILabActive,0);ymDPILabLoopConfig=YMDPILabConfigPreset(4);
}
static struct sockaddr_in dest4(void){struct sockaddr_in a={.sin_len=sizeof(a),.sin_family=AF_INET,.sin_port=htons(443),.sin_addr={0x04030201}};return a;}
static void client4(int fd){mf[fd].type=SOCK_STREAM;mf[fd].ttl=57;mf[fd].local.ss_family=AF_INET;}
static struct sockaddr_in6 dest6(void){struct sockaddr_in6 a={.sin6_len=sizeof(a),.sin6_family=AF_INET6,.sin6_port=htons(443),.sin6_addr={{0x20,1,0x48,0x60}}};return a;}
static YMDPILabSession*session(void){
 YMDPILabSession*s=calloc(1,sizeof(*s));s->client=50;s->upstream=51;s->mapIndex=0;s->family=AF_INET;s->token=99;s->created=s->lastIO=1000;
 s->up=malloc(YMDPILabMaxWire);s->flat=malloc(YMDPILabMaxHandshake);s->down=malloc(YMDPILabRelayCapacity);s->config=YMDPILabConfigPreset(1);s->preset=1;
 mf[50].ttl=mf[51].ttl=57;mf[50].connected=mf[51].connected=true;
 ymDPILabSessions[0]=s;ymDPILabTuples[0]=(YMDPILabTuple){.used=true,.accepted=true,.family=AF_INET,.port=123,.token=99};
 atomic_store(&ymDPILabActive,1);YMDPILabOwnAdd(50,99);YMDPILabOwnAdd(51,99);return s;
}
static size_t fixture(uint8_t*out){
 const char*host="r3---sn-long.googlevideo.com";size_t hn=strlen(host);
 uint8_t flat[500]={1,0,0,0,3,3};size_t p=38;flat[p++]=0;flat[p++]=0;flat[p++]=2;flat[p++]=0x13;flat[p++]=1;flat[p++]=1;flat[p++]=0;
 YMDPILabPut16(flat+p,9+hn);p+=2;flat[p++]=0;flat[p++]=0;YMDPILabPut16(flat+p,5+hn);p+=2;YMDPILabPut16(flat+p,3+hn);p+=2;flat[p++]=0;YMDPILabPut16(flat+p,hn);p+=2;memcpy(flat+p,host,hn);p+=hn;
 size_t h=p-4;flat[1]=(uint8_t)(h>>16);flat[2]=(uint8_t)(h>>8);flat[3]=(uint8_t)h;out[0]=0x16;out[1]=3;out[2]=1;YMDPILabPut16(out+3,p);memcpy(out+5,flat,p);return p+5;
}
int main(void){
 reset();YMDPILabTuple keys[YMDPILabSessionLimit]={0};
 for(int i=0;i<64;++i)CHECK(YMDPILabTupleReserve(keys,AF_INET,(uint16_t)(i+1),(uint64_t)(i+2),100)==i);
 CHECK(YMDPILabTupleReserve(keys,AF_INET,123,999,100)==-1);CHECK(YMDPILabTupleReserve(keys,AF_INET,1,999,100)==-1);
 CHECK(!YMDPILabTupleRelease(keys,0,999));CHECK(YMDPILabTupleRelease(keys,0,2));CHECK(YMDPILabTupleReserve(keys,AF_INET,123,999,100)==0);
 size_t offset=0;CHECK(!YMDPILabAdvance(&offset,20,3,0)&&offset==3);CHECK(!YMDPILabAdvance(&offset,20,-1,EAGAIN)&&offset==3);
 CHECK(!YMDPILabAdvance(&offset,20,-1,EINTR));CHECK(YMDPILabAdvance(&offset,20,18,0)==EIO);CHECK(YMDPILabAdvance(&offset,20,0,0)==EPIPE);
 YMDPILabTTLSocket ctx={51,AF_INET};YMDPILabTTLState ttl;mf[51].ttl=57;
 CHECK(YMDPILabTTLBegin(&ttl,(YMDPILabTTLIO){YMDPILabTTLGetSocket,YMDPILabTTLSetSocket},&ctx,2));CHECK(mf[51].ttl==2);
 CHECK(YMDPILabTTLRestore(&ttl,(YMDPILabTTLIO){YMDPILabTTLGetSocket,YMDPILabTTLSetSocket},&ctx)&&mf[51].ttl==57);
 ttlGetFail=1;CHECK(YMDPILabTTLBegin(&ttl,(YMDPILabTTLIO){YMDPILabTTLGetSocket,YMDPILabTTLSetSocket},&ctx,2)&&ttl.usedFallback&&ttl.original==64);
 ttlGetFail=0;CHECK(YMDPILabTTLRestore(&ttl,(YMDPILabTTLIO){YMDPILabTTLGetSocket,YMDPILabTTLSetSocket},&ctx)&&mf[51].ttl==64);
 ttlLowFail=1;CHECK(!YMDPILabTTLBegin(&ttl,(YMDPILabTTLIO){YMDPILabTTLGetSocket,YMDPILabTTLSetSocket},&ctx,2)&&ttl.setError==EACCES);
 ttlLowFail=0;CHECK(YMDPILabTTLRestore(&ttl,(YMDPILabTTLIO){YMDPILabTTLGetSocket,YMDPILabTTLSetSocket},&ctx));
 for(int original=-1;original<=0;++original){mf[51].ttl=original;ctx.family=AF_INET6;
 CHECK(YMDPILabTTLBegin(&ttl,(YMDPILabTTLIO){YMDPILabTTLGetSocket,YMDPILabTTLSetSocket},&ctx,2)&&ttl.original==original&&!ttl.usedFallback);
 CHECK(YMDPILabTTLRestore(&ttl,(YMDPILabTTLIO){YMDPILabTTLGetSocket,YMDPILabTTLSetSocket},&ctx)&&mf[51].ttl==original);}
 reset();struct sockaddr_in dst=dest4();client4(20);atomic_store(&ymDPILabRunning,false);
 CHECK(!YMDPILabConnect(20,(void*)&dst,sizeof(dst)));CHECK(!queries&&!bindCalls&&connectCalls==1);
 reset();client4(20);CHECK(YMDPILabOwnAdd(20,12));CHECK(!YMDPILabConnect(20,(void*)&dst,sizeof(dst)));CHECK(!queries&&!bindCalls);
 reset();client4(20);mf[20].bound=3;CHECK(!YMDPILabConnect(20,(void*)&dst,sizeof(dst)));CHECK(!bindCalls&&YMDPILabAddressPort(&mf[20].peer)==htons(443));
 reset();client4(20);CHECK(!YMDPILabConnect(20,(void*)&dst,sizeof(dst)));CHECK(bindCalls==1&&nosigCalls==1&&YMDPILabIsListener(&mf[20].peer));
 CHECK(YMDPILabTupleFind(ymDPILabTuples,AF_INET,htons(40020))==0);
 /* Alias follows tuple: closing primary does not lose the original peer. */
 mf[21]=mf[20];((struct sockaddr_in*)&mf[20].local)->sin_addr.s_addr=htonl(INADDR_LOOPBACK);mf[21].local=mf[20].local;
 struct sockaddr_storage out={0};socklen_t olen=sizeof(out);errno=EDOM;CHECK(!YMDPILabGetpeername(21,(void*)&out,&olen));CHECK(YMDPILabAddressPort(&out)==htons(443)&&olen==sizeof(dst));
 CHECK(!YMDPILabCloseNoCancel(20));olen=2;memset(&out,0,sizeof(out));CHECK(!YMDPILabGetpeername(21,(void*)&out,&olen)&&olen==sizeof(dst));CHECK(ymDPILabTuples[0].used);
 reset();client4(20);connectResult=-1;connectError=EINPROGRESS;CHECK(YMDPILabConnect(20,(void*)&dst,sizeof(dst))==-1&&errno==EINPROGRESS);CHECK(ymDPILabTuples[0].used);
 reset();client4(20);connectResult=-1;connectError=ECONNREFUSED;CHECK(YMDPILabConnect(20,(void*)&dst,sizeof(dst))==-1&&errno==ECONNREFUSED);CHECK(!ymDPILabTuples[0].used);
 reset();client4(20);nosigFail=1;CHECK(!YMDPILabConnect(20,(void*)&dst,sizeof(dst)));CHECK(YMDPILabAddressPort(&mf[20].peer)==htons(443));
 reset();client4(20);((struct sockaddr_in*)&mf[20].local)->sin_addr.s_addr=123;CHECK(!YMDPILabConnect(20,(void*)&dst,sizeof(dst)));CHECK(!bindCalls);
 reset();client4(20);mf[20].type=SOCK_DGRAM;CHECK(!YMDPILabConnect(20,(void*)&dst,sizeof(dst)));CHECK(!bindCalls);
 reset();client4(20);struct sockaddr_in dns=dst;dns.sin_port=htons(53);CHECK(!YMDPILabConnect(20,(void*)&dns,sizeof(dns)));CHECK(!bindCalls);
 reset();struct sockaddr_in6 v6=dest6();mf[20].type=SOCK_STREAM;mf[20].local.ss_family=AF_INET6;
 CHECK(!YMDPILabConnect(20,(void*)&v6,sizeof(v6)));CHECK(YMDPILabIsListener(&mf[20].peer)&&ymDPILabTuples[0].family==AF_INET6);
 reset();mf[20].type=SOCK_STREAM;mf[20].local.ss_family=AF_INET6;ymDPILabPort6=0;
 CHECK(!YMDPILabConnect(20,(void*)&v6,sizeof(v6)));CHECK(!bindCalls&&YMDPILabAddressPort(&mf[20].peer)==htons(443));
 reset();mf[20].type=SOCK_STREAM;mf[20].local.ss_family=AF_INET6;struct sockaddr_in6 mapped=v6;memset(&mapped.sin6_addr,0,sizeof(mapped.sin6_addr));mapped.sin6_addr.s6_addr[10]=mapped.sin6_addr.s6_addr[11]=255;
 CHECK(!YMDPILabConnect(20,(void*)&mapped,sizeof(mapped)));CHECK(!bindCalls&&YMDPILabAddressPort(&mf[20].peer)==htons(443));
 reset();client4(20);for(int i=0;i<64;++i)CHECK(YMDPILabTupleReserve(ymDPILabTuples,AF_INET,(uint16_t)(i+1),(uint64_t)(i+1),1000)==i);
 CHECK(!YMDPILabConnect(20,(void*)&dst,sizeof(dst)));CHECK(YMDPILabAddressPort(&mf[20].peer)==htons(443));
 reset();YMDPILabSession*s=session();s->planActive=true;s->plan.wireLength=12;s->plan.disorderEnd=3;s->plan.cuts[0]=3;s->plan.cutCount=1;s->upLength=12;memset(s->up,7,12);s->config.drainMs=20;s->config.pauseMs=0;
 mf[51].sendMaximum=1;CHECK(!YMDPILabWriteUp(s,1000)&&s->upOffset==1&&mf[51].ttl==1);
 mf[51].sendError=EAGAIN;CHECK(!YMDPILabWriteUp(s,1001)&&s->upOffset==1);mf[51].sendError=EINTR;CHECK(!YMDPILabWriteUp(s,1002)&&s->upOffset==1);
 mf[51].sendError=0;mf[51].sendMaximum=-1;CHECK(!YMDPILabWriteUp(s,1003)&&s->draining&&s->upOffset==3);
 int oldSends=sendCalls;CHECK(!YMDPILabWriteUp(s,1022)&&sendCalls==oldSends&&mf[51].ttl==1);
 CHECK(!YMDPILabWriteUp(s,1023)&&s->upOffset==12&&mf[51].ttl==57&&!s->planActive&&s->sent==12);
 YMDPILabDestroy(0,0,NULL);CHECK(mf[50].closed&&mf[51].closed&&!ymDPILabTuples[0].used&&atomic_load(&ymDPILabActive)==0);
 for(int branch=0;branch<5;++branch){reset();s=session();s->ttl=(YMDPILabTTLState){.original=57,.low=2,.touched=true};mf[51].ttl=2;
 if(branch==0)YMDPILabDestroy(0,EPIPE,NULL);
 if(branch==1){s->lastIO=0;YMDPILabService(0,61000);}
 if(branch==2){s->connecting=true;s->created=0;YMDPILabService(0,11000);}
 if(branch==3){mf[50].recvError=ECONNRESET;YMDPILabService(0,1001);}
 if(branch==4){ttlRestoreFail=1;YMDPILabDestroy(0,EPIPE,NULL);}
 CHECK(!ymDPILabSessions[0]&&mf[51].closed);CHECK(branch==4?mf[51].ttl==2:mf[51].ttl==57);}
 reset();s=session();s->planActive=true;s->plan.wireLength=s->upLength=12;s->plan.disorderEnd=3;s->plan.cuts[0]=3;s->plan.cutCount=1;
 mf[51].sendError=EPIPE;CHECK(YMDPILabWriteUp(s,1001)==EPIPE&&mf[51].ttl==1);YMDPILabDestroy(0,EPIPE,NULL);CHECK(mf[51].ttl==57);
 reset();s=session();s->ttl=(YMDPILabTTLState){.original=57,.low=2,.touched=true};s->draining=true;s->drainUntil=1001;s->planActive=true;s->plan.wireLength=s->upLength=12;s->upOffset=3;mf[51].ttl=2;ttlRestoreFail=1;
 CHECK(YMDPILabWriteUp(s,1001)==EACCES&&sendCalls==0);YMDPILabDestroy(0,EACCES,NULL);CHECK(mf[51].closed);
 reset();s=session();s->connecting=true;mf[51].connected=false;mf[51].soError=ECONNREFUSED;YMDPILabService(0,1001);CHECK(!ymDPILabSessions[0]&&mf[51].closed);
 reset();s=session();s->helloPending=true;s->upLength=0;YMDPILabService(0,4000);CHECK(!s->helloPending&&!s->flat);
 memcpy(mf[50].received,"not tls",7);mf[50].receiveLength=7;YMDPILabService(0,4001);CHECK(mf[51].sentLength==7&&!memcmp(mf[51].sent,"not tls",7));YMDPILabDestroy(0,0,NULL);
 reset();s=session();s->helloPending=true;s->upLength=fixture(s->up);size_t original=s->upLength;YMDPILabInspect(s,false);CHECK(s->planActive&&!s->helloPending&&s->plan.transformed&&s->upLength>original);
 CHECK(strstr(s->hello.hostname,"googlevideo.com")!=NULL);YMDPILabDestroy(0,0,NULL);
 reset();s=session();watchFail=1;YMDPILabService(0,1001);CHECK(!ymDPILabSessions[0]&&mf[50].closed&&mf[51].closed);
 reset();s=session();memcpy(mf[50].received,"application data",16);mf[50].receiveLength=16;
 YMDPILabService(0,1001);CHECK(mf[51].sentLength==16&&!memcmp(mf[51].sent,"application data",16));CHECK(mf[50].readEnabled&&!s->upLength);
 memcpy(mf[51].received,"reply",5);mf[51].receiveLength=5;YMDPILabService(0,1002);CHECK(mf[50].sentLength==5&&s->received==5);YMDPILabDestroy(0,0,NULL);
 reset();s=session();mf[50].eof=mf[51].eof=true;YMDPILabService(0,1001);CHECK(!ymDPILabSessions[0]&&!ymDPILabTuples[0].used&&shutdownCalls==2);
 reset();s=session();s->helloPending=true;s->upLength=fixture(s->up);size_t fixtureSize=s->upLength;
 memcpy(mf[50].received,s->up+4,fixtureSize-4);mf[50].receiveLength=fixtureSize-4;s->upLength=4;
 YMDPILabInspect(s,false);CHECK(s->helloPending);YMDPILabService(0,1001);CHECK(!s->helloPending&&s->planActive);YMDPILabDestroy(0,0,NULL);
 reset();client4(20);CHECK(!YMDPILabConnect(20,(void*)&dst,sizeof(dst)));acceptFD=50;acceptPort=htons(40020);mf[50].type=SOCK_STREAM;
 YMDPILabAccept(10,1001);CHECK(ymDPILabSessions[0]&&mf[50].nosig&&mf[100].nosig&&YMDPILabOwn(100));YMDPILabDestroy(0,0,NULL);
 reset();acceptFD=50;acceptPort=htons(123);YMDPILabAccept(10,1001);CHECK(mf[50].closed&&!ymDPILabSessions[0]);
 reset();client4(20);CHECK(!YMDPILabConnect(20,(void*)&dst,sizeof(dst)));acceptFD=50;acceptPort=htons(40020);nosigFail=1;YMDPILabAccept(10,1001);
 CHECK(!ymDPILabTuples[0].used&&mf[50].closed&&mf[100].closed);
 reset();CHECK(YMDPILabTupleReserve(ymDPILabTuples,AF_INET,123,99,0)==0);stopOnPoll=true;YMDPILabWorker(NULL);CHECK(!ymDPILabTuples[0].used&&mf[700].closed);
 reset();s=session();s->plan.disorderEnd=3;s->plan.wireLength=99;s->plan.cutCount=1;s->plan.cuts[0]=3;s->config.fastTail=4;
 YMDPILabAddTailCuts(s);CHECK(s->plan.cutCount==4&&s->plan.cuts[1]==27&&s->plan.cuts[2]==51&&s->plan.cuts[3]==75);YMDPILabDestroy(0,0,NULL);
 reset();s=session();s->config.rotator=true;s->hello.policy=YMA13TLSHostPolicyMedia;atomic_store(&ymDPILabPathKind,1);atomic_store(&ymDPILabPathGeneration,5);
 YMDPILabChooseLearned(s);CHECK(s->preset==4&&s->pathKind==1);YMDPILabLearn(s,false);CHECK(ymDPILabLearned[1].failures==1);
 s->learned=false;YMDPILabLearn(s,false);CHECK(ymDPILabLearned[1].preset==1&&!ymDPILabLearned[1].failures);
 s->learned=false;s->preset=2;YMDPILabLearn(s,true);CHECK(ymDPILabLearned[1].preset==2&&ymDPILabLearned[1].successful);
 atomic_store(&ymDPILabPathKind,2);YMDPILabChooseLearned(s);CHECK(s->preset==4&&ymDPILabLearned[1].preset==2);
 atomic_store(&ymDPILabPathGeneration,6);atomic_store(&ymDPILabPathKind,1);YMDPILabChooseLearned(s);CHECK(s->preset==2&&ymDPILabLearned[1].successful&&ymDPILabLearned[1].generation==6);
 s->learned=false;s->pathGeneration=5;YMDPILabLearn(s,false);CHECK(!ymDPILabLearned[1].failures);
 YMDPILabResetLearned();CHECK(atomic_load(&ymDPILabPathGeneration)==7&&!ymDPILabLearned[1].preset);YMDPILabDestroy(0,0,NULL);
 reset();s=session();s->planActive=true;s->plan.wireLength=s->upLength=12;s->nextSend=1005;stopOnPoll=true;YMDPILabWorker(NULL);CHECK(lastWait==5&&!ymDPILabSessions[0]);
 reset();s=session();s->planActive=true;s->plan.wireLength=s->upLength=12;s->upOffset=3;s->draining=true;s->drainUntil=1008;
 s->ttl=(YMDPILabTTLState){.original=57,.low=2,.touched=true};mf[51].ttl=2;stopOnPoll=true;YMDPILabWorker(NULL);CHECK(lastWait==8&&mf[51].ttl==57&&!ymDPILabSessions[0]);
 reset();atomic_store(&ymDPILabRunning,false);ymDPILabQueue=-1;ymDPILabListener4=ymDPILabListener6=-1;ymDPILabPort4=ymDPILabPort6=0;
 CHECK(!YMDPILabLoopbackStart(YMDPILabConfigPreset(0))&&nextFD==100);
 bindFailFamily=AF_INET6;CHECK(YMDPILabLoopbackStart(YMDPILabConfigPreset(4)));CHECK(ymDPILabPort4&&!ymDPILabPort6&&ymDPILabWorkerCreated);
 YMDPILabLoopbackStop();CHECK(!atomic_load(&ymDPILabRunning)&&threadJoins==1&&ymDPILabQueue==-1);
 reset();atomic_store(&ymDPILabRunning,false);queueFail=1;CHECK(!YMDPILabLoopbackStart(YMDPILabConfigPreset(4)));CHECK(!ymDPILabWorkerCreated);
 reset();atomic_store(&ymDPILabRunning,false);threadFail=1;CHECK(!YMDPILabLoopbackStart(YMDPILabConfigPreset(4)));CHECK(!ymDPILabPort4&&!ymDPILabPort6&&ymDPILabQueue==-1);
 CHECK(!lockDepth);printf("DPI Lab loopback runtime: %d checks PASS\n",checks);return 0;
}
'''

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--cc')
    args = parser.parse_args()
    cc = find_compiler(args.cc)
    source = (ROOT / 'Files/Headers/YMDPILabLoopback.h').read_text(encoding='utf-8')
    source = re.sub(r'^#(?:include|import) [<"].*$', '', source, flags=re.M)
    with tempfile.TemporaryDirectory(prefix='youmod-dpi-loopback-') as folder:
        folder = Path(folder)
        path = folder / 'test.c'
        path.write_text(PLATFORM + '\n#include "YMDPILabTLS.h"\n' + source + TEST, encoding='utf-8')
        output = folder / 'test.exe'
        command = [cc, '-std=c11', '-Wall', '-Wextra', '-Werror', '-Wno-unused-function',
                   '-Wno-unused-variable', '-D_CRT_SECURE_NO_WARNINGS=1',
                   '-I', str(ROOT / 'Files/Headers'), str(path), '-o', str(output)]
        subprocess.run(command, check=True)
        subprocess.run([str(output)], check=True)

if __name__ == '__main__':
    main()
