// Test target only: forwards to the real public main after choosing a compiled
// fault. No environment/config/product flag can activate these seams.
#include "capability_report.h"
#ifdef wmain
#undef wmain
#endif
int analyzer_product_wmain(int,wchar_t**);
int wmain(int argc,wchar_t** argv){
 if(argc<3)return 2;
 const std::wstring seam=argv[1];
 using namespace analyzer;
 if(seam==L"producer")capability::testCommonFault(capability::CommonFault::producer);
 else if(seam==L"validator")capability::testCommonFault(capability::CommonFault::validator);
 else if(seam==L"relation")capability::testCommonFault(capability::CommonFault::relation);
 else if(seam==L"write")testOutputFault(true);
 else if(seam==L"deny")runtimeFaults().denyRoot=true;
 else if(seam==L"module")runtimeFaults().moduleCycle=0;
 else if(seam==L"metadata")testMetadataLimit(true);
 else if(seam!=L"none")return 2;
 argv[1]=argv[0];return analyzer_product_wmain(argc-1,argv+1);
}
