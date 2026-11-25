#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <windows.h>
typedef int (*init_t)(int,char**,void**);
typedef int (*dec_t)(void*,const void*,void**,uint32_t*);
typedef void (*fr_t)(void*,void*);
static void* g;
static void run(const char* label, const uint8_t* code, long long base, long long end, const char* arch){
  struct { uint32_t asid; long long start,end; const char* arch; const char* sla; const uint8_t* bytes; long long blen; long long base; const uint32_t* cw; uint32_t cwc; uint32_t flags; } req;
  req.asid=0; req.start=base; req.end=end; req.arch=arch;
  req.sla="D:\\prog\\github\\ghidra\\Ghidra\\Processors\\x86\\data\\languages\\x86.sla";
  req.bytes=code; req.blen=16; req.base=base; req.cw=NULL; req.cwc=0; req.flags=0;
  void* res=NULL; uint32_t cnt=0;
  dec_t dec=(dec_t)GetProcAddress(GetModuleHandleA("out\\ghidra_disasm.dll"),"ghidra_disasm_batch_decode");
  int rc=dec(g,&req,&res,&cnt);
  printf("%s rc=%d cnt=%u\n",label,rc,cnt); fflush(stdout);
  if(rc==0){
    uint8_t* b=(uint8_t*)res;
    for(uint32_t i=0;i<cnt;i++){ uint8_t* di=b+i*96; uint32_t ft; uint64_t addr; memcpy(&addr,di,8); memcpy(&ft,di+24,4); printf("  i=%u addr=0x%llx ft=%u\n",i,(unsigned long long)addr,ft); fflush(stdout); }
    fr_t fr=(fr_t)GetProcAddress(GetModuleHandleA("out\\ghidra_disasm.dll"),"ghidra_disasm_batch_free");
    fr(g,res);
  }
}
int main(){
  SetConsoleOutputCP(65001);
  HMODULE h=LoadLibraryA("out\\ghidra_disasm.dll");
  init_t init=(init_t)GetProcAddress(h,"ghidra_disasm_init");
  char* argv[2]; argv[0]="x"; argv[1]="D:\\prog\\github\\ghidra\\Ghidra\\Processors\\x86\\data\\languages\\x86.sla";
  init(2,argv,&g);
  uint8_t b1[16]={0x55,0x89,0xE5,0x5D,0xC3,0,0,0,0,0,0,0,0,0,0,0};
  uint8_t b2[16]={0xEB,0x05,0x74,0x02,0xC3,0,0,0,0,0,0,0,0,0,0,0};
  uint8_t b3[16]={0xEB,0x05,0xEB,0xFB,0,0,0,0,0,0,0,0,0,0,0,0};
  uint8_t b4[8]={0xCB,0xC2,0x04,0x00,0,0,0,0};
  run("base",b1,0,5,NULL);
  run("branch",b2,0x100,0x105,NULL);
  run("hi",b3,0x401000,0x401004,NULL);
  run("retf",b4,0x401000,0x401004,"x86:LE:32:default");
  printf("done\n");
  return 0;
}
