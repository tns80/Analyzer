#include "core.h"
namespace analyzer {
static uint16_t u16(const std::vector<uint8_t>& b,size_t p){if(p>b.size()||2>b.size()-p)throw Error(4,"PE_BOUNDS","peHeaders","Truncated 16-bit field");return uint16_t(b[p])|uint16_t(b[p+1])<<8;}
static uint32_t u32(const std::vector<uint8_t>& b,size_t p){if(p>b.size()||4>b.size()-p)throw Error(4,"PE_BOUNDS","peHeaders","Truncated 32-bit field");return uint32_t(b[p])|uint32_t(b[p+1])<<8|uint32_t(b[p+2])<<16|uint32_t(b[p+3])<<24;}
Pe::Pe(File& f,Json& r):file(f){
 if(f.size<2||u16(f.read(0,2),0)!=0x5a4d)throw Error(4,"NON_PE","peHeaders","DOS signature absent");
 auto dos=f.read(0,64);if(u16(dos,0)!=0x5a4d)throw Error(4,"NON_PE","peHeaders","DOS signature absent");
 auto nt=uint64_t(u32(dos,60));if(nt<64)throw Error(4,"PE_OFFSET","peHeaders","Invalid e_lfanew");
 auto coff=f.read(nt,24);if(u32(coff,0)!=0x4550)throw Error(4,"NON_PE","peHeaders","PE signature absent");
 auto count=u16(coff,6),optSize=u16(coff,20),ch=u16(coff,22),machine=u16(coff,4);
 if(count>96)throw Error(4,"SECTION_LIMIT","peHeaders","More than 96 sections");
 if(!(ch&2)||(ch&0x2000))throw Error(4,"INPUT_IMAGE_TYPE","peHeaders","Only executable non-DLL images accepted");
 auto opt=f.read(nt+24,optSize);auto magic=u16(opt,0);if(magic!=0x10b&&magic!=0x20b)throw Error(4,"PE_FORMAT","peHeaders","Unsupported optional header");
 is64=magic==0x20b;size_t dirOffset=is64?112:96;
 if(optSize<dirOffset)throw Error(4,"PE_OPTIONAL","peHeaders","Optional header too small");
 imageBase=is64?(uint64_t(u32(opt,24))|(uint64_t(u32(opt,28))<<32)):uint64_t(u32(opt,28));
 headers=u32(opt,60);uint64_t table=nt+24+optSize,tableEnd=table+uint64_t(count)*40;
 if(headers<tableEnd||headers>f.size)throw Error(4,"PE_HEADERS","peHeaders","Invalid SizeOfHeaders");
 uint32_t numDirs=u32(opt,dirOffset-4);
 if(numDirs>(optSize-dirOffset)/8)throw Error(4,"PE_DIRECTORY","peHeaders","Data directory outside optional header");
 for(uint32_t i=0;i<numDirs;++i)dirs.push_back({u32(opt,dirOffset+8*i),u32(opt,dirOffset+8*i+4)});
 auto bytes=f.read(table,size_t(count)*40);
 for(size_t i=0;i<count;++i){
  auto p=i*40;Section s{u32(bytes,p+12),u32(bytes,p+8),u32(bytes,p+20),u32(bytes,p+16)};
  auto extent=std::max(s.virtualSize,s.rawSize);
  if(uint64_t(s.va)+extent>0x100000000ULL||uint64_t(s.raw)+s.rawSize>f.size||(s.rawSize&&s.raw<headers)||(extent&&s.va<headers))
   throw Error(4,"PE_SECTION","peHeaders","Invalid section extent");
  for(auto old:sections){
   auto oldExtent=std::max(old.virtualSize,old.rawSize);
   if((extent&&oldExtent&&uint64_t(s.va)<uint64_t(old.va)+oldExtent&&uint64_t(old.va)<uint64_t(s.va)+extent)||
      (s.rawSize&&old.rawSize&&uint64_t(s.raw)<uint64_t(old.raw)+old.rawSize&&uint64_t(old.raw)<uint64_t(s.raw)+s.rawSize))
    throw Error(4,"PE_OVERLAP","peHeaders","Overlapping/ambiguous sections");
  }
  sections.push_back(s);
 }
 std::string arch="unknown";
 switch(machine){case 0x14c:arch="x86";break;case 0x8664:arch="x64";break;case 0xaa64:arch="arm64";break;case 0xa641:arch="arm64ec";break;case 0xa64e:arch="arm64x";break;}
 r["application"]["architecture"]=arch;
 r["staticAnalysis"]["pe"]={{"machine",machine},{"format",is64?"PE32+":"PE32"},{"characteristics",ch},{"isDll",false},{"clrHeaderStatus","not_assessed"}};
 r["staticAnalysis"]["imports"]["delay"]["directoryPresent"]=dir(13).first!=0||dir(13).second!=0;
 r["analysis"]["stageStatus"]["peHeaders"]="complete";
 if(arch!="x86"&&arch!="x64")diagnostic(r,"PLATFORM_NOT_VERIFIED","warning","peHeaders","Header mapping only; native execution support not verified");
}
uint64_t Pe::map(uint32_t rva,size_t size)const{
 if(rva<headers&&size<=uint64_t(headers)-rva)return rva;
 for(auto s:sections)if(rva>=s.va&&uint64_t(rva)-s.va<s.rawSize&&size<=uint64_t(s.rawSize)-(rva-s.va))return uint64_t(s.raw)+(rva-s.va);
 throw Error(4,"RVA_BOUNDS","imports","RVA lacks unambiguous file bytes: "+std::to_string(rva));
}
}
