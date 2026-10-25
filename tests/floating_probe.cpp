#include "permitcore/permit_client.hpp"
#include <iostream>
#include <iomanip>
int main(int argc,char** argv) {
 if(argc>=4 && std::string(argv[2])=="feature") {
  permitcore::ValidateResult result;for(int index=4;index<argc;index++)result.features.push_back(argv[index]);
  std::cout<<"{\"released\":"<<(result.has_feature(argv[3])?"true":"false")<<"}";return 0;
 }
 if(argc!=3 && argc!=5) return 2;
 permitcore::PermitClient client(argv[1],10,false);std::string operation=argv[2];
 if(operation=="meter"){bool recorded=client.try_meter("QA-METER-KEY","qa_export",argc==5?std::stoi(argv[3]):3,argc==5?argv[4]:"{}");std::cout<<"{\"released\":"<<(recorded?"true":"false")<<"}";return 0;}
 if(operation=="deactivate"){bool removed=client.deactivate("qa-tenant","QA-DEVICE-KEY","11111111-2222-3333-4444-555555555555");std::cout<<"{\"released\":"<<(removed?"true":"false")<<"}";return 0;}
 if(operation=="checkin") {bool released=client.try_checkin("qa-floating-token");client.checkin("qa-floating-token");std::cout<<"{\"released\":"<<(released?"true":"false")<<"}";return 0;}
 auto result=operation=="checkout"?client.checkout("QA-FLOAT-KEY","qa-device","QA desktop"):client.heartbeat("qa-floating-token");
 std::cout<<"{\"success\":"<<(result.success?"true":"false")<<",\"sessionToken\":"<<std::quoted(result.session_token)<<",\"expiresAt\":"<<std::quoted(result.expires_at)<<",\"errorCode\":"<<std::quoted(result.error_code)<<"}";
}
