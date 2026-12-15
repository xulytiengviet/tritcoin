// Experimental TritCoin UTXO reference. No network or issuance.
#pragma once
#include <openssl/evp.h>
#include <array>
#include <cstdint>
#include <limits>
#include <map>
#include <memory>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>
#include <algorithm>

namespace tritcoin {
using Bytes = std::vector<uint8_t>;
using Hash = std::array<uint8_t,32>;
using Amount = uint64_t;
constexpr size_t MAX_IO=64, MAX_DATA=80, PK=1952, SIG=3309;
constexpr Amount MAX_MONEY=21000000ULL*100000000ULL;
constexpr char ALPHABET[]="abcdefghijklmnopqrstuvwxyz ";
enum class Op : uint8_t { CHECKPQ=1, CHECKHEIGHT_PQ=2, RETURN=0x6a };
inline void require(bool b) { if(!b) throw std::invalid_argument("invalid TritCoin object"); }
inline void put(Bytes& b,uint64_t n,unsigned k) {
    for(unsigned i=0;i<k;++i) { b.push_back(uint8_t(n & 255)); n >>= 8; }
}
template<class T> inline void append(Bytes& b,const T& x){ b.insert(b.end(),x.begin(),x.end()); }
inline Hash hash(const char* domain,const Bytes& bytes) {
    Bytes b;
    while(*domain) b.push_back(uint8_t(*domain++));
    b.push_back(0); append(b,bytes);
    Hash h{}; unsigned n=0;
    if(EVP_Digest(b.data(),b.size(),h.data(),&n,EVP_sha256(),nullptr)!=1 || n!=h.size())
        throw std::runtime_error("SHA256 unavailable");
    return h;
}
inline std::array<int8_t,3> tryte(uint8_t d) {
    require(d<27);
    return {int8_t(d/9-1),int8_t(d%9/3-1),int8_t(d%3-1)};
}
inline uint8_t digit(const std::array<int8_t,3>& t) {
    for(auto x:t) require(x>=-1 && x<=1);
    return uint8_t(9*(t[0]+1)+3*(t[1]+1)+t[2]+1);
}
inline std::string amount_base27(Amount n) {
    std::string s(14,'a');
    for(size_t i=s.size();i>0;--i){s[i-1]=ALPHABET[n%27]; n/=27;}
    return s;
}
// 14 unsigned base27 digits = 42 balanced trits; CDC-T5 MSB first, -1 padding.
inline std::array<uint8_t,9> pack_amount(Amount n) {
    std::array<uint8_t,14> ds{};
    for(size_t i=ds.size();i>0;--i){ds[i-1]=uint8_t(n%27);n/=27;}
    std::array<uint8_t,9> out{}; size_t j=0;
    for(auto d:ds) for(auto t:tryte(d)){out[j/5]=uint8_t(out[j/5]*3+t+1);++j;}
    while(j%5){out[j/5]=uint8_t(out[j/5]*3);++j;}
    return out;
}
inline Amount unpack_amount(const std::array<uint8_t,9>& b) {
    std::array<uint8_t,45> d{};size_t i=0;
    for(auto x:b){require(x<=242);unsigned v=x;
        for(int j=4;j>=0;--j){d[i+size_t(j)]=uint8_t(v%3);v/=3;} i+=5;}
    require(d[42]==0 && d[43]==0 && d[44]==0);
    Amount n=0;
    for(i=0;i<42;i+=3){unsigned k=9*d[i]+3*d[i+1]+d[i+2];
        require(n<=(std::numeric_limits<Amount>::max()-k)/27); n=n*27+k;}
    return n;
}
struct OutPoint {
    Hash txid{}; uint32_t index=0;
    bool operator<(const OutPoint& b) const {
        return txid<b.txid || (txid==b.txid && index<b.index);
    }
};
struct Output {
    Amount value=0; Op op=Op::CHECKPQ; Hash key{}; uint32_t height=0; Bytes data;
};
struct Input { OutPoint prev; Bytes pub,sig; };
struct Tx { Hash chain{}; std::vector<Input> in; std::vector<Output> out; };
inline Hash key_id(const Bytes& pub) {
    require(pub.size()==PK); return hash("TRITCOIN/KEY/1",pub);
}
inline bool valid_output(const Output& o){
    if(o.op==Op::RETURN) return o.value==0 && o.key==Hash{} && o.height==0 && o.data.size()<=MAX_DATA;
    if(o.op!=Op::CHECKPQ && o.op!=Op::CHECKHEIGHT_PQ) return false;
    return o.value>0 && o.value<=MAX_MONEY && o.data.empty() &&
        (o.op==Op::CHECKPQ ? o.height==0 : o.height>0);
}
inline void write_output(Bytes& b,const Output& o) {
    require(valid_output(o)); append(b,pack_amount(o.value));b.push_back(uint8_t(o.op));
    if(o.op==Op::RETURN){put(b,o.data.size(),1);append(b,o.data);}
    else {append(b,o.key);if(o.op==Op::CHECKHEIGHT_PQ)put(b,o.height,4);}
}
inline Bytes body(const Tx& t) {
    require(!t.in.empty() && t.in.size()<=MAX_IO && !t.out.empty() && t.out.size()<=MAX_IO);
    Bytes b{1};append(b,t.chain);put(b,t.in.size(),2);
    for(const auto& i:t.in){append(b,i.prev.txid);put(b,i.prev.index,4);}
    put(b,t.out.size(),2); for(const auto& o:t.out)write_output(b,o);
    return b;
}
inline Hash txid(const Tx& t){return hash("TRITCOIN/TXID/1",body(t));}
inline Bytes signing_message(const Tx& t,size_t i,const Output& prev) {
    require(i<t.in.size()); Bytes b;
    const std::string tag="TRITCOIN/SPEND/1";append(b,tag);b.push_back(0);
    append(b,body(t));put(b,i,4);write_output(b,prev);return b;
}
inline Bytes wire(const Tx& t) {
    Bytes b=body(t);
    for(const auto& i:t.in){require(i.pub.size()==PK && i.sig.size()==SIG);append(b,i.pub);append(b,i.sig);}
    return b;
}
inline Hash witness_id(const Tx& t){return hash("TRITCOIN/WTXID/1",wire(t));}
struct Reader {
    const Bytes& b; size_t p=0;
    uint64_t num(unsigned k){require(k<=8 && k<=b.size()-p);uint64_t x=0;
        for(unsigned i=0;i<k;++i) x|=uint64_t(b[p++])<<(8*i);
        return x;
    }
    Bytes take(size_t n){require(n<=b.size()-p);Bytes x(b.begin()+p,b.begin()+p+n);p+=n;return x;}
    template<size_t N> std::array<uint8_t,N> arr(){auto x=take(N);std::array<uint8_t,N> a{};std::copy(x.begin(),x.end(),a.begin());return a;}
};
inline Tx parse(const Bytes& b) {
    require(b.size()<=400000);Reader r{b};require(r.num(1)==1);Tx t;t.chain=r.arr<32>();
    auto ni=r.num(2);require(ni>0 && ni<=MAX_IO);
    for(size_t i=0;i<ni;++i){Input in;in.prev.txid=r.arr<32>();in.prev.index=uint32_t(r.num(4));t.in.push_back(std::move(in));}
    auto no=r.num(2);require(no>0 && no<=MAX_IO);
    for(size_t i=0;i<no;++i){Output o;o.value=unpack_amount(r.arr<9>());o.op=Op(r.num(1));
        if(o.op==Op::RETURN){auto n=r.num(1);require(n<=MAX_DATA);o.data=r.take(size_t(n));}
        else {require(o.op==Op::CHECKPQ || o.op==Op::CHECKHEIGHT_PQ);o.key=r.arr<32>();if(o.op==Op::CHECKHEIGHT_PQ)o.height=uint32_t(r.num(4));}
        require(valid_output(o));t.out.push_back(std::move(o));}
    for(auto& i:t.in){i.pub=r.take(PK);i.sig=r.take(SIG);}
    require(r.p==b.size());return t;
}
using PKey=std::unique_ptr<EVP_PKEY,decltype(&EVP_PKEY_free)>;
using MD=std::unique_ptr<EVP_MD_CTX,decltype(&EVP_MD_CTX_free)>;
inline bool verify(const Bytes& pub,const Bytes& sig,const Bytes& message) {
    if(pub.size()!=PK || sig.size()!=SIG)return false;
    PKey k(EVP_PKEY_new_raw_public_key_ex(nullptr,"ML-DSA-65","provider=default",pub.data(),pub.size()),EVP_PKEY_free);
    MD ctx(EVP_MD_CTX_new(),EVP_MD_CTX_free);
    return k && ctx && EVP_DigestVerifyInit_ex(ctx.get(),nullptr,nullptr,nullptr,"provider=default",k.get(),nullptr)==1 &&
        EVP_DigestVerify(ctx.get(),sig.data(),sig.size(),message.data(),message.size())==1;
}
using Utxos=std::map<OutPoint,Output>;
inline bool add_money(Amount& a,Amount b){if(a>MAX_MONEY || b>MAX_MONEY-a)return false;a+=b;return true;}
// Caller supplies authenticated chain ID, validated height and UTXO snapshot.
// Single writer only. No coinbase, mint, fee redistribution or chain selection here.
inline bool apply(Utxos& state,const Tx& t,const Hash& chain,uint32_t height,Amount& fee) {
    try {
        if(t.chain!=chain)return false;
        const auto id=txid(t);Amount ins=0,outs=0;std::set<OutPoint> seen;
        for(const auto& o:t.out)if(!add_money(outs,o.value))return false;
        for(size_t i=0;i<t.in.size();++i){
            const auto& in=t.in[i];auto it=state.find(in.prev);
            if(!seen.insert(in.prev).second || it==state.end())return false;
            const auto& o=it->second;
            if(!valid_output(o) || o.op==Op::RETURN || height<o.height || in.pub.size()!=PK || in.sig.size()!=SIG ||
               key_id(in.pub)!=o.key || !add_money(ins,o.value) || !verify(in.pub,in.sig,signing_message(t,i,o)))return false;
        }
        if(outs>ins)return false;
        for(size_t i=0;i<t.out.size();++i)if(state.count({id,uint32_t(i)}))return false;
        Utxos next=state;
        for(const auto& in:t.in)next.erase(in.prev);
        for(size_t i=0;i<t.out.size();++i)if(t.out[i].op!=Op::RETURN)next.emplace(OutPoint{id,uint32_t(i)},t.out[i]);
        state.swap(next);fee=ins-outs;return true;
    } catch(const std::invalid_argument&) { return false; }
}
} // namespace tritcoin
