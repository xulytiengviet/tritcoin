#pragma once
#include "../core/tritcoin.hpp"
#include <openssl/rand.h>
#include <openssl/crypto.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <iomanip>
#include <sstream>
namespace ttcpc {
using namespace tritcoin;
constexpr Amount COIN=100000000, GRANT=100*COIN;
constexpr size_t MAX_WALLETS=64, MAX_LOG=2000, MAX_STORE=32*1024*1024;
using Seed=std::array<uint8_t,32>;
inline void need(bool b,const char* why){if(!b)throw std::runtime_error(why);}
template<size_t N> std::string b26(std::array<uint8_t,N> b,size_t width){
    std::string out(width,'A');
    for(size_t i=width;i>0;--i){unsigned rem=0;for(auto& v:b){unsigned n=rem*256+v;v=uint8_t(n/26);rem=n%26;}out[i-1]=char('A'+rem);}
    need(std::all_of(b.begin(),b.end(),[](uint8_t x){return x==0;}),"Base26 overflow");return out;
}
template<size_t N> std::array<uint8_t,N> un26(const std::string& s){
    std::array<uint8_t,N> b{};
    for(char c:s){need(c>='A'&&c<='Z',"Address must use A-Z only");unsigned carry=unsigned(c-'A');
        for(size_t j=N;j>0;--j){unsigned n=unsigned(b[j-1])*26+carry;b[j-1]=uint8_t(n);carry=n>>8;}
        need(carry==0,"Base26 overflow");}return b;
}
inline std::string address(const Hash& id){
    auto h=hash("TRITCOIN/PC-ADDR/1",Bytes(id.begin(),id.end()));
    std::array<uint8_t,4> chk{};std::copy_n(h.begin(),4,chk.begin());
    return "CVNSS"+b26(id,55)+b26(chk,7);
}
inline Hash decode_address(const std::string& a){
    need(a.size()==67&&a.substr(0,5)=="CVNSS","Invalid CVNSS address length or prefix");
    auto h=un26<32>(a.substr(5,55));need(address(h)==a,"Invalid address checksum");return h;
}
inline Seed new_seed(){Seed s{};need(RAND_priv_bytes(s.data(),int(s.size()))==1,"Secure RNG failed");return s;}
inline PKey key(const Seed& s){
    std::unique_ptr<EVP_PKEY_CTX,decltype(&EVP_PKEY_CTX_free)> ctx(EVP_PKEY_CTX_new_from_name(nullptr,"ML-DSA-65","provider=default"),EVP_PKEY_CTX_free);
    need(ctx && EVP_PKEY_keygen_init(ctx.get())==1,"ML-DSA-65 keygen unavailable");
    Seed seed=s;
    OSSL_PARAM params[]={OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ML_DSA_SEED,seed.data(),seed.size()),OSSL_PARAM_construct_end()};
    int ok=EVP_PKEY_CTX_set_params(ctx.get(),params);
    EVP_PKEY* raw=nullptr;
    if(ok==1)ok=EVP_PKEY_generate(ctx.get(),&raw);
    OPENSSL_cleanse(seed.data(),seed.size());
    PKey k(raw,EVP_PKEY_free);need(ok==1&&bool(k),"ML-DSA-65 deterministic seed keygen failed");return k;
}
inline Bytes pubkey(const Seed& s){auto k=key(s);Bytes p(PK);size_t n=p.size();need(EVP_PKEY_get_raw_public_key(k.get(),p.data(),&n)==1&&n==PK,"Public key failed");return p;}
inline Hash id(const Seed& s){return key_id(pubkey(s));}
inline Bytes sign(const Seed& s,const Bytes& msg){
    auto k=key(s);MD ctx(EVP_MD_CTX_new(),EVP_MD_CTX_free);need(bool(ctx),"Sign context failed");
    need(EVP_DigestSignInit_ex(ctx.get(),nullptr,nullptr,nullptr,"provider=default",k.get(),nullptr)==1,"Sign init failed");
    Bytes sig(SIG);size_t n=sig.size();need(EVP_DigestSign(ctx.get(),sig.data(),&n,msg.data(),msg.size())==1&&n==SIG,"Sign failed");return sig;
}
inline std::string money(Amount a){std::ostringstream o;o<<a/COIN<<'.'<<std::setw(8)<<std::setfill('0')<<a%COIN;return o.str();}
inline Amount parse_money(const std::string& s){
    need(!s.empty()&&s.size()<=17,"Invalid amount");Amount n=0,frac=0;unsigned digits=0,whole=0;bool dot=false;
    for(char c:s){if(c=='.'&&!dot){dot=true;continue;}need(c>='0'&&c<='9',"Use decimal TTC amount");
        if(dot){need(++digits<=8,"Maximum 8 decimal places");frac=frac*10+unsigned(c-'0');}
        else{need(++whole<=8,"Amount too large");n=n*10+unsigned(c-'0');}}
    need(whole>0&&(!dot||digits>0),"Invalid decimal amount");while(digits++<8)frac*=10;
    need(n<=MAX_MONEY/COIN,"Amount too large");n=n*COIN+frac;need(n>0&&n<=MAX_MONEY,"Amount outside range");return n;
}
struct Lab {
    std::vector<Seed> seeds; // index 0 is local faucet, not a user wallet
    std::vector<Bytes> journal;
    Utxos state;
    Hash chain{};
    static Lab fresh(){Lab l;for(int i=0;i<3;++i)l.seeds.push_back(new_seed());l.replay();return l;}
    Hash owner(size_t i)const{return id(seeds.at(i));}
    void replay(){
        need(seeds.size()>=3&&seeds.size()<=MAX_WALLETS&&journal.size()<=MAX_LOG,"Invalid wallet store");
        std::set<Hash> owners;for(auto& s:seeds)need(owners.insert(id(s)).second,"Duplicate wallet");
        auto f=owner(0);chain=hash("TRITCOIN/PC-GENESIS/1",Bytes(f.begin(),f.end()));
        state.clear();state.emplace(OutPoint{chain,0},Output{MAX_MONEY,Op::CHECKPQ,f,0,{}});
        for(auto& b:journal){auto t=parse(b);Amount fee=0;need(apply(state,t,chain,1,fee)&&fee==0,"Invalid journal transaction");}
        need(total()==MAX_MONEY,"Supply invariant failed");
    }
    Amount total()const{Amount n=0;for(auto& p:state)need(add_money(n,p.second.value),"Supply overflow");return n;}
    Amount balance(const Hash& h)const{Amount n=0;for(auto& p:state)if(p.second.key==h)need(add_money(n,p.second.value),"Balance overflow");return n;}
    void transfer(size_t from,const Hash& to,Amount amt){
        need(journal.size()<MAX_LOG,"Local laboratory journal is full");
        need(amt>0&&amt<=MAX_MONEY,"Invalid amount");auto source=owner(from);need(source!=to,"Choose another address");
        Tx t;t.chain=chain;Amount sum=0;auto p=pubkey(seeds.at(from));
        for(const auto& x:state)if(x.second.key==source&&x.second.op==Op::CHECKPQ){
            need(t.in.size()<MAX_IO,"Too many UTXOs; consolidate first");need(add_money(sum,x.second.value),"Input overflow");
            t.in.push_back(Input{x.first,p,{}});if(sum>=amt)break;}
        need(sum>=amt,"Insufficient TTC");t.out.push_back({amt,Op::CHECKPQ,to,0,{}});
        if(sum>amt)t.out.push_back({sum-amt,Op::CHECKPQ,source,0,{}});
        for(size_t i=0;i<t.in.size();++i)t.in[i].sig=sign(seeds.at(from),signing_message(t,i,state.at(t.in[i].prev)));
        auto encoded=wire(t);Utxos next=state;Amount fee=1;
        need(apply(next,parse(encoded),chain,1,fee)&&fee==0,"Core rejected payment");
        journal.push_back(std::move(encoded));state.swap(next);need(total()==MAX_MONEY,"Supply invariant failed");
    }
    void faucet(const Hash& to){need(to!=owner(0),"Cannot grant to faucet");transfer(0,to,GRANT);}
    Bytes serialize()const{
        Bytes b{'T','T','C','P','C',1};put(b,seeds.size(),2);for(auto& s:seeds)append(b,s);
        put(b,journal.size(),4);for(auto& x:journal){need(b.size()+4+x.size()<=MAX_STORE,"Store size limit");put(b,x.size(),4);append(b,x);}return b;
    }
    static Lab deserialize(const Bytes& b){
        need(b.size()<=MAX_STORE,"Store too large");Reader r{b};need(r.take(6)==Bytes({'T','T','C','P','C',1}),"Wrong store version");
        Lab l;auto n=r.num(2);need(n>=3&&n<=MAX_WALLETS,"Wallet count");for(size_t i=0;i<n;++i)l.seeds.push_back(r.arr<32>());
        n=r.num(4);need(n<=MAX_LOG,"Journal count");for(size_t i=0;i<n;++i){auto len=r.num(4);need(len<=400000,"Transaction size");l.journal.push_back(r.take(size_t(len)));}
        need(r.p==b.size(),"Trailing store bytes");l.replay();return l;
    }
};
} // namespace ttcpc
