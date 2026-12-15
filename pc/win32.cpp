#include <windows.h>
#include <wincrypt.h>
#include <shlobj.h>
#include <shellapi.h>
#include <commdlg.h>
#include <filesystem>
#include <cstring>
#include <fstream>
#include "wallet.hpp"
using namespace ttcpc;
namespace fs=std::filesystem;
static Lab lab;static fs::path store;static HWND win,combo,addr,bal,dest,amount,history,status;
static HANDLE mutex_handle=nullptr;
static HFONT font;
enum {SELECT=100,COPY,NEW_WALLET,FAUCET,SEND,OPEN_PAGE,IMPORT};
static std::wstring wide(const std::string& s){return std::wstring(s.begin(),s.end());}
static std::string read_ascii(HWND h,size_t max){
    int n=GetWindowTextLengthW(h);need(n>=0&&size_t(n)<=max,"Text too long");
    std::wstring w(size_t(n)+1,L'\0');GetWindowTextW(h,w.data(),n+1);w.resize(size_t(n));
    std::string s;for(wchar_t c:w){need(c>=32&&c<=126,"ASCII only");s.push_back(char(c));}return s;
}
static void set(HWND h,const std::string& s){SetWindowTextW(h,wide(s).c_str());}
static Bytes crypt(const Bytes& b,bool protect){
    DATA_BLOB in{DWORD(b.size()),const_cast<BYTE*>(b.data())},out{};
    BOOL ok=protect?CryptProtectData(&in,L"TritCoin local test wallet",nullptr,nullptr,nullptr,CRYPTPROTECT_UI_FORBIDDEN,&out):
        CryptUnprotectData(&in,nullptr,nullptr,nullptr,nullptr,CRYPTPROTECT_UI_FORBIDDEN,&out);
    need(ok!=0,"Windows DPAPI failed");
    Bytes result(out.pbData,out.pbData+out.cbData);SecureZeroMemory(out.pbData,out.cbData);LocalFree(out.pbData);return result;
}
static Bytes read_file(const fs::path& p,size_t cap){
    auto n=fs::file_size(p);need(n<=cap,"File too large");Bytes b(static_cast<size_t>(n));
    std::ifstream f(p,std::ios::binary);need(bool(f.read(reinterpret_cast<char*>(b.data()),std::streamsize(b.size()))),"File read failed");return b;
}
static void save(const Lab& l){
    auto raw=l.serialize();auto b=crypt(raw,true);OPENSSL_cleanse(raw.data(),raw.size());
    auto tmp=store;tmp+=L".tmp";
    HANDLE f=CreateFileW(tmp.c_str(),GENERIC_WRITE,0,nullptr,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,nullptr);
    need(f!=INVALID_HANDLE_VALUE,"Cannot create wallet store");DWORD written=0;
    BOOL ok=WriteFile(f,b.data(),DWORD(b.size()),&written,nullptr)&&written==b.size()&&FlushFileBuffers(f);CloseHandle(f);
    need(ok!=0,"Cannot save wallet");need(MoveFileExW(tmp.c_str(),store.c_str(),MOVEFILE_REPLACE_EXISTING|MOVEFILE_WRITE_THROUGH)!=0,"Cannot replace wallet");
}
static void init(){
    wchar_t folder[MAX_PATH]{};need(SHGetFolderPathW(nullptr,CSIDL_LOCAL_APPDATA|CSIDL_FLAG_CREATE,nullptr,SHGFP_TYPE_CURRENT,folder)==S_OK,"Local app data unavailable");
    fs::path dir=fs::path(folder)/L"TritCoinPC";fs::create_directories(dir);store=dir/L"wallet.dat";
    if(fs::exists(store)){auto raw=crypt(read_file(store,MAX_STORE+65536),false);lab=Lab::deserialize(raw);OPENSSL_cleanse(raw.data(),raw.size());}
    else {lab=Lab::fresh();save(lab);}
}
static size_t selected(){auto n=SendMessageW(combo,CB_GETCURSEL,0,0);need(n>=0,"Select wallet");return size_t(n)+1;}
static void update(){
    auto h=lab.owner(selected());set(addr,address(h));set(bal,money(lab.balance(h))+" TTC");
    std::string s="Local PC testnet | Faucet: "+money(lab.balance(lab.owner(0)))+" TTC\r\n";
    s+="Total supply: "+money(lab.total())+" TTC | "+std::to_string(lab.journal.size())+" transactions\r\n\r\n";
    for(size_t i=lab.journal.size();i>0;--i){auto t=parse(lab.journal[i-1]);auto& o=t.out[0];s+="#"+std::to_string(i)+"  "+money(o.value)+" TTC -> "+address(o.key)+"\r\n";}
    set(history,s);
}
static void list_wallets(size_t n){
    SendMessageW(combo,CB_RESETCONTENT,0,0);
    for(size_t i=1;i<lab.seeds.size();++i){auto s=L"Wallet "+std::to_wstring(i);SendMessageW(combo,CB_ADDSTRING,0,reinterpret_cast<LPARAM>(s.c_str()));}
    SendMessageW(combo,CB_SETCURSEL,n-1,0);update();
}
static void change(Lab next){save(next);lab=std::move(next);update();set(status,"Transaction accepted by ML-DSA-65 / UTXO core.");}
static HWND ctl(const wchar_t* cls,const wchar_t* text,DWORD style,int x,int y,int w,int h,int id=0){
    HWND v=CreateWindowExW(0,cls,text,WS_CHILD|WS_VISIBLE|style,x,y,w,h,win,reinterpret_cast<HMENU>(INT_PTR(id)),GetModuleHandleW(nullptr),nullptr);
    SendMessageW(v,WM_SETFONT,reinterpret_cast<WPARAM>(font),TRUE);return v;
}
static void copy_address(){
    auto w=wide(address(lab.owner(selected())));need(OpenClipboard(win)!=0,"Clipboard unavailable");EmptyClipboard();
    HGLOBAL mem=GlobalAlloc(GMEM_MOVEABLE,(w.size()+1)*sizeof(wchar_t));if(!mem){CloseClipboard();throw std::runtime_error("Clipboard allocation");}
    auto p=GlobalLock(mem);if(!p){GlobalFree(mem);CloseClipboard();throw std::runtime_error("Clipboard lock");}
    memcpy(p,w.c_str(),(w.size()+1)*sizeof(wchar_t));GlobalUnlock(mem);
    if(!SetClipboardData(CF_UNICODETEXT,mem)){GlobalFree(mem);CloseClipboard();throw std::runtime_error("Clipboard write");}CloseClipboard();set(status,"Receive address copied.");
}
static void page(){
    wchar_t path[32768]{};DWORD n=GetModuleFileNameW(nullptr,path,32768);need(n>0&&n<32768,"Executable path");
    auto p=fs::path(path).parent_path()/L"testnet.html";
    need(fs::exists(p),"Faucet page missing");need(INT_PTR(ShellExecuteW(win,L"open",p.c_str(),nullptr,nullptr,SW_SHOWNORMAL))>32,"Cannot open faucet page");
}
static void import_request(){
    wchar_t p[MAX_PATH]{};OPENFILENAMEW o{};o.lStructSize=sizeof(o);o.hwndOwner=win;o.lpstrFilter=L"TritCoin request (*.ttc)\0*.ttc\0All files\0*.*\0";o.lpstrFile=p;o.nMaxFile=MAX_PATH;o.Flags=OFN_FILEMUSTEXIST|OFN_NOCHANGEDIR;
    if(!GetOpenFileNameW(&o))return;
    auto b=read_file(p,128);std::string s(b.begin(),b.end());need(s.rfind("TTC-PC-FAUCET/1\n",0)==0,"Invalid request");auto target=s.substr(16);
    if(!target.empty()&&target.back()=='\n')target.pop_back();
    auto h=decode_address(target);need(h==lab.owner(selected()),"Request must match selected local wallet");
    auto next=lab;next.faucet(h);change(std::move(next));
}
static LRESULT CALLBACK proc(HWND w,UINT msg,WPARAM wp,LPARAM lp){
    if(msg==WM_CREATE){win=w;font=(HFONT)GetStockObject(DEFAULT_GUI_FONT);
        ctl(L"STATIC",L"TritCoin Core v0.1.0 | LOCAL TESTNET - NO REAL VALUE",0,16,12,680,24);
        ctl(L"STATIC",L"Wallet:",0,16,43,64,22);combo=ctl(L"COMBOBOX",L"",CBS_DROPDOWNLIST|WS_VSCROLL,86,40,260,180,SELECT);
        ctl(L"BUTTON",L"New wallet",BS_PUSHBUTTON,360,40,128,28,NEW_WALLET);
        ctl(L"STATIC",L"Balance:",0,16,80,70,22);bal=ctl(L"STATIC",L"",0,86,80,400,24);
        ctl(L"STATIC",L"Receive address (CVNSS)",0,16,112,400,20);
        addr=ctl(L"EDIT",L"",WS_BORDER|ES_READONLY|ES_AUTOHSCROLL,16,136,680,26);
        ctl(L"BUTTON",L"Copy address",0,16,172,142,30,COPY);
        ctl(L"BUTTON",L"Receive 100 TTC",0,168,172,162,30,FAUCET);
        ctl(L"BUTTON",L"Faucet page",0,340,172,145,30,OPEN_PAGE);
        ctl(L"BUTTON",L"Import request",0,495,172,160,30,IMPORT);
        ctl(L"STATIC",L"Send to:",0,16,220,72,22);dest=ctl(L"EDIT",L"",WS_BORDER|ES_AUTOHSCROLL,86,216,610,27);
        ctl(L"STATIC",L"TTC:",0,16,255,72,22);amount=ctl(L"EDIT",L"1.0",WS_BORDER|ES_AUTOHSCROLL,86,251,200,26);
        ctl(L"BUTTON",L"Send TTC",0,300,249,150,31,SEND);
        history=ctl(L"EDIT",L"",WS_BORDER|ES_MULTILINE|ES_READONLY|WS_VSCROLL|ES_AUTOVSCROLL,16,296,680,190);
        status=ctl(L"STATIC",L"Ready. Local experiment only.",0,16,498,680,25);
        list_wallets(1);return 0;}
    if(msg==WM_COMMAND){try{switch(LOWORD(wp)){
        case SELECT:if(HIWORD(wp)==CBN_SELCHANGE)update();break;
        case COPY:copy_address();break;
        case NEW_WALLET:{auto next=lab;need(next.seeds.size()<MAX_WALLETS,"Wallet limit");next.seeds.push_back(new_seed());save(next);lab=std::move(next);list_wallets(lab.seeds.size()-1);break;}
        case FAUCET:{auto next=lab;next.faucet(lab.owner(selected()));change(std::move(next));break;}
        case SEND:{auto target=decode_address(read_ascii(dest,67));bool local=false;for(size_t i=1;i<lab.seeds.size();++i)local|=lab.owner(i)==target;
            need(local,"This PC testnet accepts only local wallet addresses");auto n=parse_money(read_ascii(amount,17));
            if(MessageBoxW(w,L"Confirm local test transaction?",L"TritCoin",MB_YESNO|MB_ICONQUESTION)==IDYES){auto next=lab;next.transfer(selected(),target,n);change(std::move(next));}break;}
        case OPEN_PAGE:page();break;
        case IMPORT:import_request();break;
        }}catch(const std::exception& e){MessageBoxW(w,wide(e.what()).c_str(),L"TritCoin error",MB_OK|MB_ICONERROR);}return 0;}
    if(msg==WM_DESTROY){PostQuitMessage(0);return 0;}return DefWindowProcW(w,msg,wp,lp);
}
int WINAPI wWinMain(HINSTANCE h,HINSTANCE,PWSTR cmd,int show){
    try{
        if(std::wstring(cmd)==L"--self-test"){
            auto l=Lab::fresh();auto a=l.owner(1),b=l.owner(2);l.faucet(a);l.transfer(1,b,COIN);
            auto raw=l.serialize();auto decoded=crypt(crypt(raw,true),false);auto r=Lab::deserialize(decoded);
            return (r.balance(b)==COIN&&r.total()==MAX_MONEY)?0:1;
        }
        mutex_handle=CreateMutexW(nullptr,FALSE,L"Local\\TritCoinPC-single-writer");need(mutex_handle&&GetLastError()!=ERROR_ALREADY_EXISTS,"TritCoin already running");
        init();WNDCLASSW wc{};wc.hInstance=h;wc.lpfnWndProc=proc;wc.lpszClassName=L"TritCoinPC";wc.hCursor=LoadCursorW(nullptr,IDC_ARROW);wc.hbrBackground=(HBRUSH)(COLOR_WINDOW+1);
        need(RegisterClassW(&wc)!=0,"Register window failed");
        auto w=CreateWindowW(wc.lpszClassName,L"TritCoin - PC Local Testnet",WS_OVERLAPPED|WS_CAPTION|WS_SYSMENU|WS_MINIMIZEBOX,CW_USEDEFAULT,CW_USEDEFAULT,736,580,nullptr,nullptr,h,nullptr);
        need(w!=nullptr,"Window creation failed");ShowWindow(w,show);MSG msg{};while(GetMessageW(&msg,nullptr,0,0)>0){TranslateMessage(&msg);DispatchMessageW(&msg);}CloseHandle(mutex_handle);return 0;
    }catch(const std::exception& e){if(std::wstring(cmd)!=L"--self-test")MessageBoxW(nullptr,wide(e.what()).c_str(),L"TritCoin error",MB_OK|MB_ICONERROR);return 1;}
}
