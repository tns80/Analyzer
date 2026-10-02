// TEST_ONLY raw transport peer. No target, normalized notice or native backend.
// The parent exercises the actual Worker startup, private pipe decoder and ACK.
#include "trace_worker_client.h"
#include "trace_backend_asset.h"
#include <iostream>
using namespace analyzer;
using namespace analyzer::trace;
using namespace analyzer::trace::workerclient;
namespace {
void transfer(HANDLE pipe,void* bytes,DWORD count,bool writing) {
    auto* p=static_cast<char*>(bytes);
    while(count){DWORD done=0;check((writing?WriteFile(pipe,p,count,&done,nullptr):ReadFile(pipe,p,count,&done,nullptr)) && done,"test pipe transfer");p+=done;count-=done;}
}
Json read(HANDLE input) {
    std::uint32_t size=0;transfer(input,&size,4,false);check(size>0 && size<=1024*1024,"test request size");
    std::string bytes(size,'\0');transfer(input,bytes.data(),size,false);return wire::decode(bytes);
}
void write(HANDLE output,std::string bytes,std::uint32_t size=0) {
    if(!size)size=static_cast<std::uint32_t>(bytes.size());
    transfer(output,&size,4,true);if(size<=1024*1024)transfer(output,bytes.data(),size,true);
}
int peer(wchar_t** argv) {
    BOOL inJob=FALSE;check(IsProcessInJob(GetCurrentProcess(),nullptr,&inJob) && inJob,"test peer Job before frame");
    auto input=reinterpret_cast<HANDLE>(std::stoull(argv[1]));auto output=reinterpret_cast<HANDLE>(std::stoull(argv[2]));
    const std::string session=utf8(argv[3]),nonce=utf8(argv[4]);
    auto command=read(input);wire::envelope(command,session,nonce,0);check(command.at("opcode")=="describe","test command");
    Json f{{"protocolVersion",1u},{"sessionId",session},{"nonce",nonce},{"batchSequence",1u},{"opcode","unitRawData"},{"body",{{"kind","RAW_NOT_NORMALIZED"}}}};
    write(output,f.dump());auto ack=read(input);wire::envelope(ack,session,nonce,1);
    check(ack.at("opcode")=="ack" && ack.at("body").at("sequence")==1,"actual ACK");
    f["batchSequence"]=2u;
    if(session=="pipe-break")return 0;
    if(session=="malformed")write(output,"{private_script_secret");
    else if(session=="utf8")write(output,std::string("{\"x\":\"")+static_cast<char>(static_cast<unsigned char>(255))+"\"}");
    else if(session=="duplicate-key")write(output,"{\"nonce\":1,\"nonce\":2}");
    else if(session=="overlong")write(output,"",1024*1024+1);
    else {
        if(session=="nonce")f["nonce"]=std::string(32,'0');
        else if(session=="duplicate")f["batchSequence"]=1u;
        else if(session=="backward")f["batchSequence"]=0u;
        else if(session=="gap")f["batchSequence"]=3u;
        else if(session=="body-type")f["body"]=nullptr;
        else throw std::runtime_error("unknown fixed test case");
        write(output,f.dump());
    }
    return 0;
}
}
int wmain(int argc,wchar_t** argv) {
    try {
        if(argc==5)return peer(argv);
        if(argc!=2)return 2;
        const std::filesystem::path out=argv[1];std::filesystem::create_directories(out);
        wchar_t binary[32768];check(GetModuleFileNameW(nullptr,binary,32768)>0,"test binary");
        const auto ownHash=digest(binary);requireFixedWorkerAsset(binary,ownHash);
        const auto rejected=[](auto operation,const std::string& prefix){std::string message;try{operation();}catch(const std::exception& e){message=e.what();}check(message.starts_with(prefix),"fixed asset guard did not reject honestly");};
        rejected([&]{requireFixedWorkerAsset(out/L"absent-fixed-worker.exe",ownHash);},"BACKEND_UNAVAILABLE:");
        rejected([&]{requireFixedWorkerAsset(binary,std::string(64,'0'));},"BACKEND_POLICY_REJECTED:");
        rejected([&]{requireFixedWorkerAsset(binary,"");},"BACKEND_POLICY_REJECTED:");
        const Json descriptor{{"backend","frida"},{"version","17.18.0"},{"policyId","analyzer-observe-only-1"},{"hostArchitecture","x64"}};
        requireFixedDescriptor(descriptor);
        for(const auto& field:{"version","policyId","hostArchitecture"}){auto bad=descriptor;bad[field]="wrong";rejected([&]{requireFixedDescriptor(bad);},"BACKEND_POLICY_REJECTED:");}
        auto missing=descriptor;missing.erase("version");rejected([&]{requireFixedDescriptor(missing);},"PROTOCOL_ERROR:");
        Json report{{"kind","TEST_SEAM_REAL_PRIVATE_PIPE_NO_TARGET"},{"targetAttach","NOT_RUN"},{"cases",Json::array()}};
        report["fixedAssetGuards"]={{"status","PASS"},{"kind","TEST_SEAM_HASH_AND_DESCRIPTOR_ONLY"},{"cases",9},{"nativeBackend","NOT_RUN"}};
        for(const std::string name:{"malformed","utf8","duplicate-key","overlong","nonce","duplicate","backward","gap","body-type","pipe-break"}) {
            const auto path=out/name;std::filesystem::create_directories(path);
            Worker worker(binary,name,randomHex(),path);worker.send("describe");
            auto first=worker.receive(3000);check(first.at("opcode")=="unitRawData","raw first frame");worker.ack();
            std::string error;try{worker.receive(3000);}catch(const std::exception& e){error=e.what();}
            check(!error.empty(),"invalid frame accepted");
            check(driverFailureCode(error)==std::string(name=="pipe-break"?"IPC_ERROR":"PROTOCOL_ERROR"),"wrong actual error classification");
            check(error.find("private_script_secret")==std::string::npos,"raw payload leaked");
            check(worker.incoming==1,"rejected frame advanced sequence");
            check(WaitForSingleObject(worker.process.h,3000)==WAIT_OBJECT_0,"raw own peer exit");
            check(worker.exitObservation().at("exitCode")==0,"raw peer nonzero exit");
            report["cases"].push_back({{"case",name},{"status","PASS"},{"error",error},{"acceptedFrames",worker.incoming},{"exit",worker.exitObservation()}});
        }
        report["status"]="PASS";save(out/"result.json",report);std::cout<<report.dump()<<'\n';return 0;
    }catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}
}
