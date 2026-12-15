#include "tritcoin.hpp"
#include <iostream>
using namespace tritcoin;
static void check(bool b){if(!b)throw std::runtime_error("test failure");}
template<class F> void rejects(F f){try{f();}catch(const std::invalid_argument&){return;}throw std::runtime_error("expected rejection");}
static Bytes sign(EVP_PKEY* k,const Bytes& m){
    MD c(EVP_MD_CTX_new(),EVP_MD_CTX_free);check(bool(c));
    check(EVP_DigestSignInit_ex(c.get(),nullptr,nullptr,nullptr,"provider=default",k,nullptr)==1);
    Bytes s(SIG);size_t n=s.size();check(EVP_DigestSign(c.get(),s.data(),&n,m.data(),m.size())==1 && n==SIG);return s;
}
int main(){
    for(uint8_t i=0;i<27;++i)check(digit(tryte(i))==i);
    check(tryte(0)==(std::array<int8_t,3>{-1,-1,-1}));
    check(tryte(26)==(std::array<int8_t,3>{1,1,1}));
    for(Amount x=0;x<100000;++x)check(unpack_amount(pack_amount(x))==x);
    for(Amount x:std::array<Amount,3>{MAX_MONEY,UINT64_MAX,UINT64_MAX-1})check(unpack_amount(pack_amount(x))==x);
    auto bad=pack_amount(0);bad[8]=1;rejects([&]{unpack_amount(bad);});
    bad[0]=243;rejects([&]{unpack_amount(bad);});
    bad.fill(242);bad[8]=216;rejects([&]{unpack_amount(bad);});
    PKey k(EVP_PKEY_Q_keygen(nullptr,"provider=default","ML-DSA-65"),EVP_PKEY_free);check(bool(k));
    Bytes pub(PK);size_t n=pub.size();check(EVP_PKEY_get_raw_public_key(k.get(),pub.data(),&n)==1 && n==PK);
    Hash chain{};chain[0]=7;OutPoint origin{};origin.txid[0]=1;
    Output prev{1000,Op::CHECKHEIGHT_PQ,key_id(pub),20,{}};
    Utxos state{{origin,prev}};
    Tx t{chain,{{origin,pub,{}}},{{600,Op::CHECKPQ,key_id(pub),0,{}},{390,Op::CHECKPQ,key_id(pub),0,{}},{0,Op::RETURN,{},0,{1,2,3}}}};
    t.in[0].sig=sign(k.get(),signing_message(t,0,prev));
    check(verify(pub,t.in[0].sig,signing_message(t,0,prev)));
    auto encoded=wire(t);check(wire(parse(encoded))==encoded);
    auto truncated=encoded;truncated.pop_back();rejects([&]{parse(truncated);});
    auto trailing=encoded;trailing.push_back(0);rejects([&]{parse(trailing);});
    Amount fee=777;
    auto fails=[&](const Tx& z,const Hash& c,uint32_t h){check(!apply(state,z,c,h,fee));check(state.size()==1 && state.count(origin)==1 && fee==777);};
    fails(t,chain,19);Hash other=chain;other[0]++;fails(t,other,20);
    auto z=t;z.chain=other;fails(z,other,20);
    z=t;z.in[0].sig[0]^=1;fails(z,chain,20);
    z=t;z.out[0].value++;fails(z,chain,20);
    z=t;z.in.push_back(z.in[0]);fails(z,chain,20);
    z=t;z.in[0].prev.index++;fails(z,chain,20);
    z=t;z.out[2].value=1;fails(z,chain,20);
    z=t;z.out[2].data.resize(81);fails(z,chain,20);
    z=t;z.out[0].op=Op(255);fails(z,chain,20);
    z=t;z.out[0].value=1001;z.in[0].sig=sign(k.get(),signing_message(z,0,prev));fails(z,chain,20);
    z=t;z.out[0].value=MAX_MONEY;z.in[0].sig=sign(k.get(),signing_message(z,0,prev));fails(z,chain,20);
    check(apply(state,parse(encoded),chain,20,fee));check(fee==10 && state.size()==2 && !state.count(origin));
    check(!state.count({txid(t),2}));check(!apply(state,t,chain,20,fee));
    std::cout<<"PASS: CDC mapping, 100003 amount roundtrips, canonical wire, actual ML-DSA-65 and UTXO rejection cases\n";
}
