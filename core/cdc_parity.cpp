// Optional differential test against a separately authorized CDCABI C99 installation.
#include "tritcoin.hpp"
#include <cdcabi.h>
#include <iostream>
using namespace tritcoin;
int main(){
    if(!cdc_is_compatible(0x00000200,CDC_CAP_B27|CDC_CAP_T5))return 1;
    for(uint8_t d=0;d<27;++d){
        int8_t t[3]{};uint8_t ch=0;
        if(cdc_b27_encode(uint8_t(ALPHABET[d]),t)!=CDC_OK ||
            !std::equal(t,t+3,tryte(d).begin()) ||
            cdc_b27_decode(t,&ch)!=CDC_OK || ch!=uint8_t(ALPHABET[d]))return 2;
    }
    auto test=[](Amount n){
        auto s=amount_base27(n);std::array<int8_t,42> trits{},round{};
        std::array<uint8_t,9> packed{};
        for(size_t i=0;i<s.size();++i)
            if(cdc_b27_encode(uint8_t(s[i]),trits.data()+3*i)!=CDC_OK)return false;
        return cdc_t5_size(trits.size())==packed.size() &&
            cdc_t5_pack(trits.data(),trits.size(),packed.data(),packed.size())==CDC_OK &&
            packed==pack_amount(n) &&
            cdc_t5_unpack(packed.data(),packed.size(),round.data(),round.size())==CDC_OK &&
            round==trits && unpack_amount(packed)==n;
    };
    for(Amount n=0;n<100000;++n)if(!test(n))return 3;
    if(!test(MAX_MONEY)||!test(UINT64_MAX))return 4;
    std::cout<<"PASS: external CDCABI B27/T5 parity\n";
}
