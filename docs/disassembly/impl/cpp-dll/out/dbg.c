#include <stdio.h>
#include <stdint.h>
#include <windows.h>
typedef int (*init_t)(int,char**,void**);
typedef int (*dec_t)(void*,const void*,void**,uint32_t*);
typedef void (*fr_t)(void*,void*);
static void* g;
int main(){
  SetConsoleOutputCP(65001);
  HMODULE h=LoadLibraryA("out\\ghidra_disasm.dll");
  init_t init=(init_t)GetProcAddress(h,"ghidra_disasm_init");
  dec_t dec=(dec_t)GetProcAddress(h,"ghidra_disasm_batch_decode");
  fr_t fr=(fr_t)GetProcAddress(h,"ghidra_disasm_batch_free");
  char* argv[2]; argv[0]="x"; argv[1]="D:\\prog\\github\\ghidra\\Ghidra\\Processors\\x86\\data\\languages\\x86.sla";
  init(2,argv,&g);
  struct { uint32_t asid; long long start,end; const char* arch; const char* sla; const uint8_t* bytes; long long blen; long long base; const uint32_t* cw; uint32_t cwc; uint32_t flags; } req;
  uint8_t code1[16]={0x55,0x89,0xE5,0x5D,0xC3,0,0,0,0,0,0,0,0,0,0,0};
  req.asid=0; req.start=0; req.end=5; req.arch=NULL;
  req.sla="D:\\prog\\github\\ghidra\\Ghidra\\Processors\\x86\\data\\languages\\x86.sla";
  req.bytes=code1; req.blen=16; req.base=0; req.cw=NULL; req.cwc=0; req.flags=0;
  void* res=NULL; uint32_t cnt=0;
  printf("calling base batch\n"); fflush(stdout);
  int rc=dec(g,&req,&res,&cnt);
  printf("base rc=%d cnt=%u\n",rc,cnt); fflush(stdout);
  if(rc==0) fr(g,res);
  uint8_t code2[8]={0xEB,0x05,0x74,0x02,0xC3,0,0,0};
  req.start=0x100; req.end=0x105; req.bytes=code2; req.blen=16; req.base=0x100; res=NULL; cnt=0;
  printf("calling branch batch\n"); fflush(stdout);
  rc=dec(g,&req,&res,&cnt);
  printf("branch rc=%d cnt=%u\n",rc,cnt); fflush(stdout);
  if(rc==0) fr(g,res);
  uint8_t code3[16]={0xEB,0x05,0xEB,0xFB,0,0,0,0,0,0,0,0,0,0,0,0};
  req.start=0x401000ULL; req.end=0x401004ULL; req.bytes=code3; req.blen=16; req.base=0x401000ULL; res=NULL; cnt=0;
  printf("calling hi-base branch\n"); fflush(stdout);
  rc=dec(g,&req,&res,&cnt);
  printf("hi rc=%d cnt=%u\n",rc,cnt); fflush(stdout);
  if(rc==0) fr(g,res);
  uint8_t code4[8]={0xCB,0xC2,0x04,0x00,0,0,0,0};
  req.start=0x401000ULL; req.end=0x401004ULL; req.bytes=code4; req.blen=8; req.base=0x401000ULL; res=NULL; cnt=0;
  printf("calling retf\n"); fflush(stdout);
  rc=dec(g,&req,&res,&cnt);
  printf("retf rc=%d cnt=%u\n",rc,cnt); fflush(stdout);
  if(rc==0){
    uint8_t* base=(uint8_t*)res;
    for(uint32_t i=0;i<cnt;i++){ uint8_t* di=base+i*96; uint32_t ft; memcpy(&ft,di+24,4); printf("  i=%u ft=%u\n",i,ft); fflush(stdout); }
    fr(g,res);
  }
  printf("done\n"); fflush(stdout);
  return 0;
}
