#include "wallet.hpp"
#include <iostream>
using namespace ttcpc;
static void check(bool b){need(b,"test failed");}
template<class F> static void reject(F f){bool failed=false;try{f();}catch(const std::exception&){failed=true;}check(failed);}
int main(){
    auto l=Lab::fresh();auto a=l.owner(1),b=l.owner(2);
    check(a!=b&&decode_address(address(a))==a&&address(a).size()==67);
    check(decode_address(address(Hash{}))==Hash{});
    Hash max{};max.fill(255);check(decode_address(address(max))==max);
    auto wrong=address(a);wrong.back()=wrong.back()=='A'?'B':'A';reject([&]{decode_address(wrong);});
    wrong=address(a);wrong[12]='1';reject([&]{decode_address(wrong);});
    check(l.total()==MAX_MONEY&&l.balance(a)==0);
    l.faucet(a);check(l.balance(a)==100*COIN);
    l.transfer(1,b,parse_money("12.5"));check(l.balance(a)==8750000000ULL&&l.balance(b)==1250000000ULL);
    l.transfer(2,a,parse_money("2.5"));check(l.balance(a)==90*COIN&&l.balance(b)==10*COIN);
    reject([&]{l.transfer(2,a,11*COIN);});
    reject([&]{parse_money("1.000000001");});reject([&]{parse_money("-1");});
    auto saved=l.serialize();auto restored=Lab::deserialize(saved);
    check(restored.chain==l.chain&&restored.balance(a)==90*COIN&&restored.balance(b)==10*COIN&&restored.total()==MAX_MONEY);
    auto tx=parse(l.journal.back());Amount fee=0;check(!apply(restored.state,tx,restored.chain,1,fee));
    auto foreign=Lab::fresh();check(!apply(foreign.state,tx,foreign.chain,1,fee));
    saved.back()^=1;reject([&]{Lab::deserialize(saved);});
    std::cout<<"PASS: 21M cap; CVNSS address; faucet 100; A->B 12.5; B->A 2.5; balances 90/10; replay, tamper, cross-chain rejection\n";
}
