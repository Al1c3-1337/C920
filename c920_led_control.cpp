#define NOMINMAX
#include <windows.h>
#include <dshow.h>
#include <ks.h>
#include <ksmedia.h>
#include <ksproxy.h>
#include <vidcap.h>
#include <wrl/client.h>
#include <array>
#include <cstring>
#include <cwctype>
#include <iomanip>
#include <iostream>
#include <stdexcept>
#include <string>
using Microsoft::WRL::ComPtr;

// Dedicated runtime LED control for the connected legacy C920. This tool
// addresses only Peripheral selector 9; it contains no flash command path.
static const GUID peripheral = {0xFFE52D21,0x8030,0x4E2C,
    {0x82,0xD9,0xF5,0x87,0xD0,0x05,0x40,0xBD}};
static const GUID deviceInfo = {0x69678EE4,0x410F,0x40DB,
    {0xA8,0x50,0x74,0x20,0xD7,0xD8,0x24,0x0E}};
static constexpr std::array<unsigned char,5> offValue = {0x01,0x00,0x01,0x14,0x03};
static constexpr std::array<unsigned char,5> onValue = {0x01,0x01,0x01,0x14,0x03};
static constexpr std::array<unsigned char,5> autoValue = {0x01,0x03,0x01,0x00,0x03};
static constexpr std::array<unsigned char,5> blinkValue = {0x01,0x02,0x01,0x14,0x03};


static void check(HRESULT h, const char* action) {
    if (FAILED(h)) {
        char code[16]; sprintf_s(code,"%08X",static_cast<unsigned>(h));
        throw std::runtime_error(std::string(action)+" HRESULT=0x"+code);
    }
}
static std::wstring property(IPropertyBag* bag, const wchar_t* name) {
    VARIANT value; VariantInit(&value); std::wstring out;
    if (SUCCEEDED(bag->Read(name,&value,nullptr)) && value.vt==VT_BSTR) out=value.bstrVal;
    VariantClear(&value); return out;
}
static ComPtr<IBaseFilter> findCamera() {
    ComPtr<ICreateDevEnum> dev;
    check(CoCreateInstance(CLSID_SystemDeviceEnum,nullptr,CLSCTX_INPROC_SERVER,
                           IID_PPV_ARGS(&dev)),"device enumerator");
    ComPtr<IEnumMoniker> en;
    if (dev->CreateClassEnumerator(CLSID_VideoInputDeviceCategory,&en,0)!=S_OK)
        throw std::runtime_error("No video devices");
    ComPtr<IMoniker> mon, selected; ULONG fetched=0; unsigned matches=0;
    while (en->Next(1,&mon,&fetched)==S_OK) {
        ComPtr<IPropertyBag> bag;
        if (SUCCEEDED(mon->BindToStorage(nullptr,nullptr,IID_PPV_ARGS(&bag)))) {
            auto path=property(bag.Get(),L"DevicePath");
            for (auto& ch:path) ch=static_cast<wchar_t>(towlower(ch));
            if (path.find(L"vid_046d&pid_082d&mi_00")!=std::wstring::npos) {
                ++matches; selected=mon;
                std::wcout << L"C920 " << property(bag.Get(),L"FriendlyName") << L"\n";
            }
        }
        mon.Reset();
    }
    if (matches!=1) throw std::runtime_error("Expected exactly one 046D:082D video interface");
    ComPtr<IBaseFilter> filter;
    check(selected->BindToObject(nullptr,nullptr,IID_PPV_ARGS(&filter)),"bind C920");
    return filter;
}
static HRESULT get(IKsControl* ks, DWORD node, const GUID& guid, ULONG selector,
                   unsigned char* bytes, ULONG capacity, ULONG& returned) {
    KSP_NODE p={}; p.Property.Set=guid; p.Property.Id=selector;
    p.Property.Flags=KSPROPERTY_TYPE_GET|KSPROPERTY_TYPE_TOPOLOGY; p.NodeId=node;
    returned=0;
    return ks->KsProperty(reinterpret_cast<PKSPROPERTY>(&p),sizeof(p),bytes,capacity,&returned);
}
static HRESULT setLed(IKsControl* ks, DWORD node,
                      const std::array<unsigned char,5>& bytes) {
    KSP_NODE p={}; p.Property.Set=peripheral; p.Property.Id=9;
    p.Property.Flags=KSPROPERTY_TYPE_SET|KSPROPERTY_TYPE_TOPOLOGY; p.NodeId=node;
    ULONG returned=0;
    return ks->KsProperty(reinterpret_cast<PKSPROPERTY>(&p),sizeof(p),
                          const_cast<unsigned char*>(bytes.data()),
                          static_cast<ULONG>(bytes.size()),&returned);
}
static void show(const char* label, const std::array<unsigned char,5>& bytes) {
    std::cout << label << '=';
    for (auto b:bytes)
        std::cout << std::hex << std::setw(2) << std::setfill('0') << unsigned(b);
    std::cout << std::dec << " mode=" << (unsigned(bytes[1])&3)
              << " rate=" << unsigned(bytes[3]) << '\n';
}
int wmain(int argc, wchar_t** argv) {
    if (argc!=2 || (std::wstring(argv[1])!=L"status" &&
                    std::wstring(argv[1])!=L"off")) {
        std::cerr << "Usage: c920_led_control status|off\n";
        return 2;
    }
    HRESULT init=CoInitializeEx(nullptr,COINIT_MULTITHREADED);
    if (FAILED(init)) { std::cerr << "COM initialization failed\n"; return 1; }
    int result=0;
    try {
        auto filter=findCamera(); ComPtr<IKsTopologyInfo> topology;
        check(filter.As(&topology),"IKsTopologyInfo");
        DWORD count=0; check(topology->get_NumNodes(&count),"node count");
        ComPtr<IKsControl> led, info; DWORD ledNode=0, infoNode=0;
        unsigned ledMatches=0, infoMatches=0;
        for (DWORD node=0;node<count;++node) {
            ComPtr<IKsControl> ks;
            if (FAILED(topology->CreateNodeInstance(node,__uuidof(IKsControl),
                       reinterpret_cast<void**>(ks.GetAddressOf())))) continue;
            unsigned char descriptor[64]={}; ULONG returned=0;
            if (SUCCEEDED(get(ks.Get(),node,peripheral,0,descriptor,sizeof(descriptor),returned)) &&
                returned>=22 && std::memcmp(descriptor,&peripheral,sizeof(GUID))==0 &&
                (descriptor[21]&1)) {
                ++ledMatches; led=ks; ledNode=node;
            }
            returned=0;
            if (SUCCEEDED(get(ks.Get(),node,deviceInfo,0,descriptor,sizeof(descriptor),returned)) &&
                returned>=16 && std::memcmp(descriptor,&deviceInfo,sizeof(GUID))==0) {
                ++infoMatches; info=ks; infoNode=node;
            }
        }
        if (ledMatches!=1 || infoMatches!=1)
            throw std::runtime_error("Expected unique Peripheral and DeviceInfo extension units");
        unsigned char version[4]={}; ULONG returned=0;
        check(get(info.Get(),infoNode,deviceInfo,1,version,sizeof(version),returned),
              "firmware version GET");
        if (returned!=4 || std::memcmp(version,"\x05\x07\xFF\x03",4)!=0)
            throw std::runtime_error("Unexpected firmware version; refusing LED SET");
        std::array<unsigned char,5> before={}; returned=0;
        check(get(led.Get(),ledNode,peripheral,9,before.data(),5,returned),"LED GET");
        if (returned!=5) throw std::runtime_error("LED control length was not five bytes");
        show("before",before);
        if (std::wstring(argv[1])!=L"status") {
            check(setLed(led.Get(),ledNode,offValue),"LED SET");
            std::array<unsigned char,5> after={}; returned=0;
            HRESULT h=get(led.Get(),ledNode,peripheral,9,after.data(),5,returned);
            if (FAILED(h) || returned!=5 || after!=offValue) {
                setLed(led.Get(),ledNode,offValue);
                throw std::runtime_error("LED readback differed; attempted to restore prior value");
            }
            show("after",after);
        }
    } catch (const std::exception& e) { std::cerr << "ERROR " << e.what() << '\n'; result=1; }
    CoUninitialize(); return result;
}
