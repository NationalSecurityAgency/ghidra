#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <windows.h>
typedef int (*init_t)(int,char**,void**);
typedef int (*dec_t)(void*,const void*,void**,uint32_t*);
typedef void (*fr_t)(void*,void*);
static void* g; static dec_t dec; static fr_t fr;
static uint32_t ctx[2]={0x05000000u,0};
static void run(const char* label, long long base, long long end, int useCtx){
  struct R { uint32_t asid; long long start,end; const char* arch; const char* sla; const uint8_t* bytes; long long blen; long long base; const uint32_t* cw; uint32_t cwc; uint32_t flags; } req;
  static uint8_t code[22]={0x6A,0x00,0x68,0x00,0x00,0x00,0x00,0x68,0x00,0x00,0x00,0x00,0x48,0x83,0xEC,0x00,0x55,0x56,0x57,0x33,0xC0,0x00};
  req.asid=0; req.start=base; req.end=end; req.arch="x86:LE:32:default";
  req.sla="D:\\prog\\github\\ghidra\\Ghidra\\Processors\\x86\\data\\languages\\x86.sla";
  req.bytes=code; req.blen=22; req.base=base; req.cw=useCtx?ctx:NULL; req.cwc=useCtx?2:0; req.flags=0;
  void* res=NULL; uint32_t cnt=0;
  int rc=dec(g,&req,&res,&cnt);
  printf("%s rc=%d cnt=%u\n",label,rc,cnt);
  if(rc==0){ uint8_t* b=(uint8_t*)res; for(uint32_t i=0;i<cnt && i<3;i++){ uint8_t* di=b+i*96; uint32_t len,ft,st; uint64_t a; memcpy(&a,di,8); memcpy(&len,di+8,4); memcpy(&ft,di+24,4); memcpy(&st,di+92,4); printf("  i=%u addr=0x%llx len=%u ft=%u st=%u\n",i,(unsigned long long)a,len,ft,st);} fr(g,res);}
  fflush(stdout);
}
int main(){
  HMODULE h=LoadLibraryA("out\\ghidra_disasm.dll");
  init_t init=(init_t)GetProcAddress(h,"ghidra_disasm_init"); dec=(dec_t)GetProcAddress(h,"ghidra_disasm_batch_decode"); fr=(fr_t)GetProcAddress(h,"ghidra_disasm_batch_free");
  char* argv[2]; argv[0]="x"; argv[1]="D:\\prog\\github\\ghidra\\Ghidra\\Processors\\x86\\data\\languages\\x86.sla"; init(2,argv,&g);
  run("401002 fresh-session WITH ctx",0x401002,0x401002+20,1);
  run("401000 then 401002 WITH ctx",0x401000,0x401000+22,1);
  run("401002 second call WITH ctx",0x401002,0x401002+20,1);
  return 0;
}
