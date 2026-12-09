// Self-contained C920 device discovery, XU transport, and firmware workflow.
#define NOMINMAX
#include <windows.h>
#include <setupapi.h>
#include <bcrypt.h>
#include <dshow.h>
#include <ks.h>
#include <ksmedia.h>
#include <ksproxy.h>
#include <vidcap.h>
#include <wrl/client.h>
#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>
#include <cwctype>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>
#include <utility>
#include "c920_embedded_sectors.hpp"
using Microsoft::WRL::ComPtr;

namespace c920 {

// Read-only preflight helpers for the reviewed C920 LED firmware sectors.
// The XU SET calls in this section address TestDebug selectors 7 and 8.
// Firmware programming is handled separately by the unified tool.
static const GUID testDebug={0x1F5D4CA9,0xDE11,0x4487,{0x84,0x0D,0x50,0x93,0x3C,0x8E,0xC8,0xD1}};
static const GUID deviceInfo={0x69678EE4,0x410F,0x40DB,{0xA8,0x50,0x74,0x20,0xD7,0xD8,0x24,0x0E}};
static constexpr unsigned kImageSize=262144;
#ifndef C920_SECTOR_OFFSET
#define C920_SECTOR_OFFSET 0x20000
#endif
static constexpr unsigned kSectorOffset=C920_SECTOR_OFFSET;
static constexpr unsigned kSectorSize=4096;
static_assert(kSectorOffset==0x20000 || kSectorOffset==0x21000,
              "Only the reviewed C920 LED sectors may be read");
static constexpr char kOriginalHash[]="bef5fa62d070e0aba2e537b67997e74967bc60a654de0d91d963895b036f7056";
static constexpr char kPatchedHash[]="e96deb48c795ec0671431878b65c8bc5f84ae272ab0dd5ea2c838a40baf8157c";
static constexpr char kOriginalSectorHash[]="bdcc8de95649b0eb345e30b25d687478666ef2b1e87e94eb7fa149ca354497ab";
static constexpr char kPatchedSectorHash[]="91ec0e3928f5a3d79d871c43beaa9e0a6561fdf84c61e8da3488faa586938788";
static constexpr std::array<unsigned,12> kChangedOffsets={
    0x20E2E,0x20E30,0x20E32,0x20E34,0x20E35,0x20E36,
    0x20E37,0x20E38,0x20E39,0x20E3A,0x20E3B,0x20E42};

static void check(HRESULT h, const char* action) {
    if (FAILED(h)) {
        char code[16]; sprintf_s(code,"%08X",static_cast<unsigned>(h));
        throw std::runtime_error(std::string(action)+" HRESULT=0x"+code);
    }
}
static void checkNt(NTSTATUS status, const char* action) {
    if (status<0) {
        char code[16]; sprintf_s(code,"%08X",static_cast<unsigned>(status));
        throw std::runtime_error(std::string(action)+" NTSTATUS=0x"+code);
    }
}
struct ComScope {
    ComScope() { check(CoInitializeEx(nullptr,COINIT_MULTITHREADED),"CoInitializeEx"); }
    ~ComScope() { CoUninitialize(); }
    ComScope(const ComScope&)=delete;
    ComScope& operator=(const ComScope&)=delete;
};
static std::string hex(const unsigned char* data, size_t count) {
    std::ostringstream stream;
    for (size_t i=0;i<count;++i)
        stream<<std::hex<<std::setw(2)<<std::setfill('0')<<unsigned(data[i]);
    return stream.str();
}
static std::string sha256(const unsigned char* data, size_t count) {
    BCRYPT_ALG_HANDLE algorithm=nullptr;
    BCRYPT_HASH_HANDLE hash=nullptr;
    try {
        checkNt(BCryptOpenAlgorithmProvider(&algorithm,BCRYPT_SHA256_ALGORITHM,nullptr,0),"BCryptOpenAlgorithmProvider");
        DWORD objectSize=0, digestSize=0, received=0;
        checkNt(BCryptGetProperty(algorithm,BCRYPT_OBJECT_LENGTH,reinterpret_cast<PUCHAR>(&objectSize),
                                  sizeof(objectSize),&received,0),"BCryptGetProperty object size");
        checkNt(BCryptGetProperty(algorithm,BCRYPT_HASH_LENGTH,reinterpret_cast<PUCHAR>(&digestSize),
                                  sizeof(digestSize),&received,0),"BCryptGetProperty hash size");
        if (digestSize!=32 || count>0xFFFFFFFFULL) throw std::runtime_error("Unexpected SHA-256 dimensions");
        std::vector<unsigned char> object(objectSize), result(digestSize);
        checkNt(BCryptCreateHash(algorithm,&hash,object.data(),objectSize,nullptr,0,0),"BCryptCreateHash");
        checkNt(BCryptHashData(hash,const_cast<PUCHAR>(data),static_cast<ULONG>(count),0),"BCryptHashData");
        checkNt(BCryptFinishHash(hash,result.data(),digestSize,0),"BCryptFinishHash");
        BCryptDestroyHash(hash); hash=nullptr;
        BCryptCloseAlgorithmProvider(algorithm,0); algorithm=nullptr;
        return hex(result.data(),result.size());
    } catch (...) {
        if (hash) BCryptDestroyHash(hash);
        if (algorithm) BCryptCloseAlgorithmProvider(algorithm,0);
        throw;
    }
}
template<size_t N> static std::string sha256(const std::array<unsigned char,N>& data) {
    return sha256(data.data(),data.size());
}
static std::vector<unsigned char> readFile(const std::filesystem::path& path) {
    const auto size=std::filesystem::file_size(path);
    if (size!=kImageSize) throw std::runtime_error("Image must be exactly 262144 bytes");
    std::vector<unsigned char> data(static_cast<size_t>(size));
    std::ifstream input(path,std::ios::binary);
    input.read(reinterpret_cast<char*>(data.data()),static_cast<std::streamsize>(data.size()));
    if (!input || input.gcount()!=static_cast<std::streamsize>(data.size()))
        throw std::runtime_error("Could not read complete image");
    return data;
}
static void validateImages(const std::filesystem::path& originalPath,
                           const std::filesystem::path& patchedPath) {
    const auto original=readFile(originalPath);
    const auto patched=readFile(patchedPath);
    if (sha256(original.data(),original.size())!=kOriginalHash)
        throw std::runtime_error("Original image SHA-256 mismatch");
    if (sha256(patched.data(),patched.size())!=kPatchedHash)
        throw std::runtime_error("Patched image SHA-256 mismatch");
    std::vector<unsigned> changes;
    for (unsigned i=0;i<kImageSize;++i)
        if (original[i]!=patched[i]) changes.push_back(i);
    if (changes.size()!=kChangedOffsets.size() ||
        !std::equal(changes.begin(),changes.end(),kChangedOffsets.begin()))
        throw std::runtime_error("Image differences are not the reviewed 12-byte patch");
    if (sha256(original.data()+kSectorOffset,kSectorSize)!=kOriginalSectorHash ||
        sha256(patched.data()+kSectorOffset,kSectorSize)!=kPatchedSectorHash)
        throw std::runtime_error("Affected sector hash mismatch");
    if (std::memcmp(original.data()+0x20,"8423",4)!=0 ||
        std::memcmp(original.data()+0x30,"\x6D\x04\x2D\x08",4)!=0 ||
        std::memcmp(original.data()+0x34,"\x07\x05\xFF\x03",4)!=0)
        throw std::runtime_error("Original image header mismatch");
    std::cout<<"OFFLINE images exact; changed_bytes=12; sector=0x20000..0x20FFF\n";
    std::cout<<"ORIGINAL "<<kOriginalHash<<"\nPATCHED  "<<kPatchedHash<<"\n";
}

static std::wstring property(IPropertyBag* bag, const wchar_t* name) {
    VARIANT value; VariantInit(&value); std::wstring result;
    if (SUCCEEDED(bag->Read(name,&value,nullptr)) && value.vt==VT_BSTR) result=value.bstrVal;
    VariantClear(&value); return result;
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
                std::wcout<<L"C920 "<<property(bag.Get(),L"FriendlyName")<<L"\n";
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
                   unsigned char* data, ULONG capacity, ULONG& returned) {
    KSP_NODE p={}; p.Property.Set=guid; p.Property.Id=selector;
    p.Property.Flags=KSPROPERTY_TYPE_GET|KSPROPERTY_TYPE_TOPOLOGY; p.NodeId=node;
    returned=0;
    return ks->KsProperty(reinterpret_cast<PKSPROPERTY>(&p),sizeof(p),data,capacity,&returned);
}
static HRESULT setReadControl(IKsControl* ks, DWORD node, ULONG selector,
                              const unsigned char* data, ULONG length) {
    if (!((selector==7 && length==5) || (selector==8 && length==8)))
        throw std::runtime_error("Only read-mode selectors 7 and 8 are permitted");
    if (selector==7) {
        const unsigned char readMode[5]={0x80,0,0,0,0};
        const unsigned char baseline[5]={};
        if (std::memcmp(data,readMode,5)!=0 && std::memcmp(data,baseline,5)!=0)
            throw std::runtime_error("Selector 7 payload is not read mode or baseline");
    } else {
        const unsigned char baseline[8]={};
        const unsigned offset=unsigned(data[2])|(unsigned(data[3])<<8)|
                              (unsigned(data[4])<<16)|(unsigned(data[5])<<24);
        if (std::memcmp(data,baseline,8)!=0 &&
            !(data[0]==0 && data[1]==0 && data[6]==2 && data[7]==0 &&
              offset>=kSectorOffset && offset<=kSectorOffset+kSectorSize-2 && !(offset&1)))
            throw std::runtime_error("Selector 8 payload is not a two-byte sector read or baseline");
    }
    KSP_NODE p={}; p.Property.Set=testDebug; p.Property.Id=selector;
    p.Property.Flags=KSPROPERTY_TYPE_SET|KSPROPERTY_TYPE_TOPOLOGY; p.NodeId=node;
    ULONG returned=0;
    return ks->KsProperty(reinterpret_cast<PKSPROPERTY>(&p),sizeof(p),
                          const_cast<unsigned char*>(data),length,&returned);
}
struct Nodes { ComPtr<IKsControl> debug, info; DWORD debugId=0, infoId=0; };
static Nodes findNodes(IKsTopologyInfo* topology) {
    DWORD count=0; check(topology->get_NumNodes(&count),"node count");
    Nodes found; unsigned debugMatches=0, infoMatches=0;
    for (DWORD node=0;node<count;++node) {
        ComPtr<IKsControl> ks;
        if (FAILED(topology->CreateNodeInstance(node,__uuidof(IKsControl),
                   reinterpret_cast<void**>(ks.GetAddressOf())))) continue;
        unsigned char descriptor[64]={}; ULONG returned=0;
        if (SUCCEEDED(get(ks.Get(),node,testDebug,0,descriptor,sizeof(descriptor),returned)) &&
            returned==24 && std::memcmp(descriptor,&testDebug,sizeof(GUID))==0 &&
            (descriptor[20]&0xC0)==0xC0 && (descriptor[21]&1)) {
            ++debugMatches; found.debug=ks; found.debugId=node;
        }
        returned=0;
        if (SUCCEEDED(get(ks.Get(),node,deviceInfo,0,descriptor,sizeof(descriptor),returned)) &&
            returned==23 && std::memcmp(descriptor,&deviceInfo,sizeof(GUID))==0 &&
            (descriptor[20]&1)) {
            ++infoMatches; found.info=ks; found.infoId=node;
        }
    }
    if (debugMatches!=1 || infoMatches!=1)
        throw std::runtime_error("Expected unique TestDebug and DeviceInfo XUs");
    return found;
}
static void checkDeviceInfo(const Nodes& nodes) {
    unsigned char version[4]={}; ULONG returned=0;
    check(get(nodes.info.Get(),nodes.infoId,deviceInfo,1,version,sizeof(version),returned),
          "firmware version GET");
    if (returned!=4 || std::memcmp(version,"\x05\x07\xFF\x03",4)!=0)
        throw std::runtime_error("Camera firmware is not 7.5.1023");
    unsigned char usbInfo[6]={}; returned=0;
    check(get(nodes.info.Get(),nodes.infoId,deviceInfo,6,usbInfo,sizeof(usbInfo),returned),
          "USB info GET");
    if (returned!=6 || std::memcmp(usbInfo,"\x6D\x04\x2D\x08\x11\x00",6)!=0)
        throw std::runtime_error("Camera VID/PID/bcdDevice mismatch");
    std::cout<<"DEVICE firmware=7.5.1023 usb=046D:082D bcdDevice=0011\n";
}
static std::array<unsigned char,kSectorSize> readSector(IKsControl* ks, DWORD node) {
    std::array<unsigned char,kSectorSize> output={};
    for (unsigned position=0;position<kSectorSize;position+=2) {
        const unsigned offset=kSectorOffset+position;
        const std::array<unsigned char,8> operation={0,0,
            static_cast<unsigned char>(offset),static_cast<unsigned char>(offset>>8),
            static_cast<unsigned char>(offset>>16),static_cast<unsigned char>(offset>>24),2,0};
        bool success=false;
        for (unsigned attempt=0;attempt<3 && !success;++attempt) {
            if (SUCCEEDED(setReadControl(ks,node,8,operation.data(),8))) {
                unsigned char pair[2]={}; ULONG returned=0;
                const HRESULT h=get(ks,node,testDebug,9,pair,2,returned);
                if (SUCCEEDED(h) && returned==2) {
                    output[position]=pair[0]; output[position+1]=pair[1];
                    success=true;
                }
            }
            if (!success) Sleep(10);
        }
        if (!success)
            throw std::runtime_error("Flash GET failed at offset "+std::to_string(offset));
    }
    return output;
}
static std::pair<std::array<unsigned char,kSectorSize>,
                 std::array<unsigned char,kSectorSize>> readSectorTwice(const Nodes& nodes) {
    unsigned char mode[5]={}, operation[8]={}; ULONG returned=0;
    check(get(nodes.debug.Get(),nodes.debugId,testDebug,7,mode,5,returned),"mode GET");
    if (returned!=5 || std::any_of(mode,mode+5,[](unsigned char value){return value!=0;}))
        throw std::runtime_error("Selector 7 was not baseline zero");
    returned=0;
    check(get(nodes.debug.Get(),nodes.debugId,testDebug,8,operation,8,returned),"operation GET");
    if (returned!=8 || std::any_of(operation,operation+8,[](unsigned char value){return value!=0;}))
        throw std::runtime_error("Selector 8 was not baseline zero");
    const std::array<unsigned char,5> readMode={0x80,0,0,0,0};
    auto restore=[&]() {
        check(setReadControl(nodes.debug.Get(),nodes.debugId,8,operation,8),"restore operation SET");
        check(setReadControl(nodes.debug.Get(),nodes.debugId,7,mode,5),"restore mode SET");
        unsigned char actualMode[5]={}, actualOp[8]={}; ULONG got=0;
        check(get(nodes.debug.Get(),nodes.debugId,testDebug,7,actualMode,5,got),"restored mode GET");
        if (got!=5 || std::memcmp(actualMode,mode,5)!=0)
            throw std::runtime_error("Mode restore mismatch");
        got=0;
        check(get(nodes.debug.Get(),nodes.debugId,testDebug,8,actualOp,8,got),"restored operation GET");
        if (got!=8 || std::memcmp(actualOp,operation,8)!=0)
            throw std::runtime_error("Operation restore mismatch");
    };
    try {
        check(setReadControl(nodes.debug.Get(),nodes.debugId,7,readMode.data(),5),"flash read mode SET");
        unsigned char actualMode[5]={}; returned=0;
        check(get(nodes.debug.Get(),nodes.debugId,testDebug,7,actualMode,5,returned),"read mode GET");
        if (returned!=5 || std::memcmp(actualMode,readMode.data(),5)!=0)
            throw std::runtime_error("Read mode was not accepted");
        auto first=readSector(nodes.debug.Get(),nodes.debugId);
        std::cout<<"READ sector pass 1/2 SHA-256 "<<sha256(first)<<"\n";
        auto second=readSector(nodes.debug.Get(),nodes.debugId);
        std::cout<<"READ sector pass 2/2 SHA-256 "<<sha256(second)<<"\n";
        restore();
        return {first,second};
    } catch (...) {
        const HRESULT opStatus=setReadControl(nodes.debug.Get(),nodes.debugId,8,operation,8);
        const HRESULT modeStatus=setReadControl(nodes.debug.Get(),nodes.debugId,7,mode,5);
        std::cerr<<"Best-effort restore: op=0x"<<std::hex<<static_cast<unsigned>(opStatus)
                 <<" mode=0x"<<static_cast<unsigned>(modeStatus)<<std::dec<<"\n";
        throw;
    }
}
static void writeDurable(const std::filesystem::path& path,
                         const unsigned char* data, size_t count) {
    HANDLE handle=CreateFileW(path.c_str(),GENERIC_WRITE,0,nullptr,CREATE_NEW,
                              FILE_ATTRIBUTE_NORMAL|FILE_FLAG_WRITE_THROUGH,nullptr);
    if (handle==INVALID_HANDLE_VALUE)
        throw std::runtime_error("CreateFileW failed for backup or journal, Win32="+
                                 std::to_string(GetLastError()));
    try {
        size_t position=0;
        while (position<count) {
            DWORD written=0;
            const DWORD step=static_cast<DWORD>(std::min<size_t>(count-position,0x100000));
            if (!WriteFile(handle,data+position,step,&written,nullptr) || written!=step)
                throw std::runtime_error("WriteFile failed or short write");
            position+=written;
        }
        if (!FlushFileBuffers(handle)) throw std::runtime_error("FlushFileBuffers failed");
    } catch (...) { CloseHandle(handle); throw; }
    CloseHandle(handle);
}
static void saveBackup(const std::filesystem::path& directory,
                       const std::array<unsigned char,kSectorSize>& sector) {
    const auto backup=directory/L"preflash-sector.bin";
    const auto journal=directory/L"preflight-journal.json";
    if (std::filesystem::exists(backup) || std::filesystem::exists(journal))
        throw std::runtime_error("Preflight output already exists; refusing overwrite");
    std::filesystem::create_directories(directory);
    writeDurable(backup,sector.data(),sector.size());
    std::ifstream input(backup,std::ios::binary);
    std::array<unsigned char,kSectorSize> copy={};
    input.read(reinterpret_cast<char*>(copy.data()),copy.size());
    if (!input || copy!=sector) throw std::runtime_error("Saved sector backup failed reread");
    std::ostringstream json;
    json<<"{\n"
        <<"  \"schema\": 1,\n"
        <<"  \"state\": \"preflight_saved\",\n"
        <<"  \"device\": \"046d:082d\",\n"
        <<"  \"firmware\": \"7.5.1023\",\n"
        <<"  \"bcdDevice\": \"0011\",\n"
        <<"  \"sector_offset\": 131072,\n"
        <<"  \"sector_size\": 4096,\n"
        <<"  \"backup_file\": \"preflash-sector.bin\",\n"
        <<"  \"backup_sha256\": \""<<sha256(copy)<<"\",\n"
        <<"  \"original_image_sha256\": \""<<kOriginalHash<<"\",\n"
        <<"  \"patched_image_sha256\": \""<<kPatchedHash<<"\",\n"
        <<"  \"target_sector_sha256\": \""<<kPatchedSectorHash<<"\",\n"
        <<"  \"flash_write_performed\": false\n"
        <<"}\n";
    const auto text=json.str();
    writeDurable(journal,reinterpret_cast<const unsigned char*>(text.data()),text.size());
    std::cout<<"BACKUP "<<backup.string()<<" SHA-256 "<<sha256(copy)<<"\n";
    std::cout<<"JOURNAL "<<journal.string()<<"\n";
}

} // namespace c920


// Physical USB camera identity helpers used by the unified tool.
namespace c920_device_identity {

inline std::runtime_error error(const char* operation, unsigned code) {
    return std::runtime_error(std::string(operation) + " error=" +
                              std::to_string(code));
}

class DeviceSet {
public:
    explicit DeviceSet(HDEVINFO value) : value_(value) {
        if (value_ == INVALID_HANDLE_VALUE) throw error("SetupDiGetClassDevs", GetLastError());
    }
    ~DeviceSet() { SetupDiDestroyDeviceInfoList(value_); }
    DeviceSet(const DeviceSet&) = delete;
    DeviceSet& operator=(const DeviceSet&) = delete;
    HDEVINFO get() const { return value_; }
private:
    HDEVINFO value_;
};

inline std::wstring upper(std::wstring text) {
    std::transform(text.begin(), text.end(), text.begin(),
                   [](wchar_t ch) { return static_cast<wchar_t>(towupper(ch)); });
    return text;
}

inline std::wstring instanceId(HDEVINFO set, SP_DEVINFO_DATA& device) {
    std::array<wchar_t, 1024> buffer{};
    if (!SetupDiGetDeviceInstanceIdW(set, &device, buffer.data(),
                                     static_cast<DWORD>(buffer.size()), nullptr))
        throw error("SetupDiGetDeviceInstanceId", GetLastError());
    return buffer.data();
}

struct PhysicalDevice {
    std::wstring id;
};

inline PhysicalDevice findPhysicalCamera() {
    DeviceSet set(SetupDiGetClassDevsW(nullptr, L"USB", nullptr,
                                      DIGCF_PRESENT | DIGCF_ALLCLASSES));
    constexpr wchar_t prefix[] = L"USB\\VID_046D&PID_082D\\";
    PhysicalDevice result;
    unsigned matches = 0;
    for (DWORD index = 0;; ++index) {
        SP_DEVINFO_DATA device{};
        device.cbSize = sizeof(device);
        if (!SetupDiEnumDeviceInfo(set.get(), index, &device)) {
            if (GetLastError() == ERROR_NO_MORE_ITEMS) break;
            throw error("SetupDiEnumDeviceInfo camera", GetLastError());
        }
        const auto id = instanceId(set.get(), device);
        if (upper(id).rfind(prefix, 0) != 0) continue;
        ++matches;
        result.id = id;
    }
    if (matches != 1)
        throw std::runtime_error("Expected exactly one present physical USB C920");
    return result;
}

} // namespace c920_device_identity

#ifndef C920_LED_PROFILE
#error Define C920_LED_PROFILE as 0 Blink, 1 On, 2 Off, or 3 Auto
#endif
#if C920_LED_PROFILE < 0 || C920_LED_PROFILE > 3
#error C920_LED_PROFILE must be 0, 1, 2, or 3
#endif

namespace {
using namespace c920;
using Sector = std::array<unsigned char, kSectorSize>;
constexpr unsigned kLedOffset = 0x20000;
constexpr unsigned kLockOffset = 0x21000;
constexpr size_t kPackageSize = kSectorSize + 32;
using Package = std::array<unsigned char, kPackageSize>;
constexpr GUID kAit = {0x23E49ED0, 0x1178, 0x4F31,
    {0xAE, 0x52, 0xD2, 0xFB, 0x8A, 0x8D, 0x3B, 0x48}};
constexpr GUID kPeripheral = {0xFFE52D21, 0x8030, 0x4E2C,
    {0x82, 0xD9, 0xF5, 0x87, 0xD0, 0x05, 0x40, 0xBD}};
constexpr char kStockLedPackageHash[] =
    "c1b28a8dd5a2ca36a750aae0f75a40897043fd32d176ea3caf212c45d3d364a8";
constexpr char kBlinkLedPackageHash[] =
    "ded2d9c660e421725606679b26f3eef71718f884ca0768c16489a697d16fab29";
constexpr char kOnLedPackageHash[] =
    "417f3aadfe795f50f224e3f4d50289f513383b64921444bb79d4cde24abca9d6";
constexpr char kOffLedPackageHash[] =
    "bd1968fc4bca31de9f8ecce535fe1e13ea4144b111ff15601bf21d6e466f25f8";
constexpr char kStockLockPackageHash[] =
    "ce2cd31e6e458988ff440a1fd0965ad0aa12d866ba0d3077efba5cf7461b7c83";
constexpr char kPatchedLockPackageHash[] =
    "3eb52c471199c0dec76910d5a6fe5f7988f057f9f19fac3bac9f7c4f5f299cea";
#if C920_LED_PROFILE == 1
constexpr char kVariant[] = "on";
constexpr wchar_t kVariantWide[] = L"on";
constexpr char kTargetLedHash[] =
    "5ec903184bffed806f40c392eb5fd3898f0b63db976d61c5f41cb73d28e299ac";
constexpr char kTargetLedPackageHash[] =
    "417f3aadfe795f50f224e3f4d50289f513383b64921444bb79d4cde24abca9d6";
constexpr std::array<unsigned char, 5> kRuntimeLed = {1, 1, 1, 0x14, 3};
#elif C920_LED_PROFILE == 2
constexpr char kVariant[] = "off";
constexpr wchar_t kVariantWide[] = L"off";
constexpr char kTargetLedHash[] =
    "32bae14795e5372c2815a043525ef3a3e99e04430288e68d13f7fe506e3004c1";
constexpr char kTargetLedPackageHash[] =
    "bd1968fc4bca31de9f8ecce535fe1e13ea4144b111ff15601bf21d6e466f25f8";
constexpr std::array<unsigned char, 5> kRuntimeLed = {1, 0, 1, 0x14, 3};
#elif C920_LED_PROFILE == 3
constexpr char kVariant[] = "auto";
constexpr wchar_t kVariantWide[] = L"auto";
constexpr char kTargetLedHash[] =
    "bdcc8de95649b0eb345e30b25d687478666ef2b1e87e94eb7fa149ca354497ab";
constexpr char kTargetLedPackageHash[] =
    "c1b28a8dd5a2ca36a750aae0f75a40897043fd32d176ea3caf212c45d3d364a8";
constexpr std::array<unsigned char, 5> kRuntimeLed = {1, 3, 1, 0, 3};
#else
constexpr char kVariant[] = "blink";
constexpr wchar_t kVariantWide[] = L"blink";
constexpr char kTargetLedHash[] =
    "91ec0e3928f5a3d79d871c43beaa9e0a6561fdf84c61e8da3488faa586938788";
constexpr char kTargetLedPackageHash[] =
    "ded2d9c660e421725606679b26f3eef71718f884ca0768c16489a697d16fab29";
constexpr std::array<unsigned char, 5> kRuntimeLed = {1, 2, 1, 0x14, 3};
#endif
constexpr std::array<unsigned char, 5> kRuntimeAuto = {1, 3, 1, 0, 3};
constexpr std::array<unsigned char, 5> kRuntimeOff = {1, 0, 1, 0x14, 3};
constexpr std::array<unsigned char, 5> kRuntimeOn = {1, 1, 1, 0x14, 3};
constexpr std::array<unsigned char, 5> kRuntimeBlink = {1, 2, 1, 0x14, 3};

struct AitNode { ComPtr<IKsControl> ks; DWORD id = 0; };
struct PeripheralNode { ComPtr<IKsControl> ks; DWORD id = 0; };
struct Camera {
    ComScope com;
    ComPtr<IBaseFilter> filter;
    ComPtr<IKsTopologyInfo> topology;
    Nodes nodes;
    AitNode ait;
    PeripheralNode peripheral;
    explicit Camera(bool forFlash, bool requirePeripheral) {
        filter = findCamera();
        check(filter.As(&topology), "IKsTopologyInfo");
        nodes = findNodes(topology.Get());
        checkDeviceInfo(nodes);
        if (requirePeripheral) peripheral = findPeripheral(topology.Get());
        if (forFlash) ait = findAit(topology.Get());
    }
    static AitNode findAit(IKsTopologyInfo* topology) {
        DWORD count = 0;
        check(topology->get_NumNodes(&count), "AIT node count");
        AitNode result;
        unsigned matches = 0;
        for (DWORD id = 0; id < count; ++id) {
            ComPtr<IKsControl> ks;
            if (FAILED(topology->CreateNodeInstance(id, __uuidof(IKsControl),
                    reinterpret_cast<void**>(ks.GetAddressOf())))) continue;
            unsigned char descriptor[64] = {};
            ULONG returned = 0;
            if (SUCCEEDED(get(ks.Get(), id, kAit, 0, descriptor,
                    sizeof(descriptor), returned)) && returned == 23 &&
                    std::memcmp(descriptor, &kAit, sizeof(GUID)) == 0 &&
                    (descriptor[20] & 0x1C) == 0x1C) {
                result.ks = ks; result.id = id; ++matches;
            }
        }
        if (matches != 1)
            throw std::runtime_error("Expected one AIT XU with selectors 3, 4 and 5");
        return result;
    }
    static PeripheralNode findPeripheral(IKsTopologyInfo* topology) {
        DWORD count = 0;
        check(topology->get_NumNodes(&count), "Peripheral node count");
        PeripheralNode result;
        unsigned matches = 0;
        for (DWORD id = 0; id < count; ++id) {
            ComPtr<IKsControl> ks;
            if (FAILED(topology->CreateNodeInstance(id, __uuidof(IKsControl),
                    reinterpret_cast<void**>(ks.GetAddressOf())))) continue;
            unsigned char descriptor[64] = {};
            ULONG returned = 0;
            if (SUCCEEDED(get(ks.Get(), id, kPeripheral, 0, descriptor,
                    sizeof(descriptor), returned)) && returned >= 22 &&
                    std::memcmp(descriptor, &kPeripheral, sizeof(GUID)) == 0 &&
                    (descriptor[21] & 1)) {
                result.ks = ks; result.id = id; ++matches;
            }
        }
        if (matches != 1)
            throw std::runtime_error("Expected unique Peripheral XU selector 9");
        return result;
    }
};

void checkEmbedded() {
    if (sha256(c920_embedded::stockLed) != c920_embedded::stockLedHash ||
        sha256(c920_embedded::stockLock) != c920_embedded::stockLockHash)
        throw std::runtime_error("Embedded stock sector bytes failed self-check");
    if (std::string(c920_embedded::stockLedHash) != kOriginalSectorHash ||
        std::string(c920_embedded::blinkLedHash) != kPatchedSectorHash ||
        std::string(c920_embedded::onLedHash) !=
            "5ec903184bffed806f40c392eb5fd3898f0b63db976d61c5f41cb73d28e299ac" ||
        std::string(c920_embedded::offLedHash) !=
            "32bae14795e5372c2815a043525ef3a3e99e04430288e68d13f7fe506e3004c1" ||
        std::string(c920_embedded::stockLockHash) !=
            "6b15087d4042805e4fe4cb3b1b44d26792e7fce8362db78f17a5608cf947a912" ||
        std::string(c920_embedded::patchedLockHash) !=
            "a0d54742f5e242978ea5aef482ee0dacc58f5ddfda6e4d52820caa97e81d4d88")
        throw std::runtime_error("Embedded sector hash labels differ from reviewed pins");
}

template<size_t N>
Sector patched(const Sector& original,
               const std::array<c920_embedded::PatchByte, N>& patch) {
    Sector result = original;
    unsigned previous = 0;
    bool first = true;
    for (const auto& byte : patch) {
        if (byte.offset >= kSectorSize || (!first && byte.offset <= previous) ||
            result[byte.offset] == byte.value)
            throw std::runtime_error("Embedded patch has invalid offsets or unchanged bytes");
        result[byte.offset] = byte.value;
        previous = byte.offset; first = false;
    }
    return result;
}

Sector targetLedSector() {
#if C920_LED_PROFILE == 1
    auto result = patched(c920_embedded::stockLed, c920_embedded::onPatch);
#elif C920_LED_PROFILE == 2
    auto result = patched(c920_embedded::stockLed, c920_embedded::offPatch);
#elif C920_LED_PROFILE == 3
    auto result = c920_embedded::stockLed;
#else
    auto result = patched(c920_embedded::stockLed, c920_embedded::blinkPatch);
#endif
    if (sha256(result) != kTargetLedHash)
        throw std::runtime_error("Embedded LED patch SHA-256 mismatch");
    return result;
}
bool isKnownLedSector(const Sector& sector) {
    const auto blink = patched(c920_embedded::stockLed, c920_embedded::blinkPatch);
    const auto on = patched(c920_embedded::stockLed, c920_embedded::onPatch);
    const auto off = patched(c920_embedded::stockLed, c920_embedded::offPatch);
    if (sha256(blink) != c920_embedded::blinkLedHash ||
        sha256(on) != c920_embedded::onLedHash ||
        sha256(off) != c920_embedded::offLedHash)
        throw std::runtime_error("Embedded known LED variants failed SHA-256 check");
    return sector == c920_embedded::stockLed ||
           sector == blink || sector == on || sector == off;
}
Sector targetLockSector() {
    auto result = patched(c920_embedded::stockLock, c920_embedded::lockPatch);
    if (sha256(result) != c920_embedded::patchedLockHash)
        throw std::runtime_error("Embedded guard patch SHA-256 mismatch");
    return result;
}

HRESULT setReadAt(IKsControl* ks, DWORD node, ULONG selector,
                  const unsigned char* data, ULONG length) {
    if (!((selector == 7 && length == 5) || (selector == 8 && length == 8)))
        throw std::runtime_error("Unreviewed TestDebug selector blocked");
    if (selector == 7) {
        const unsigned char mode[5] = {0x80, 0, 0, 0, 0};
        const unsigned char baseline[5] = {};
        if (std::memcmp(data, mode, 5) != 0 &&
            std::memcmp(data, baseline, 5) != 0)
            throw std::runtime_error("Unreviewed TestDebug mode blocked");
    } else {
        const unsigned char baseline[8] = {};
        const unsigned offset = unsigned(data[2]) | (unsigned(data[3]) << 8) |
                                (unsigned(data[4]) << 16) | (unsigned(data[5]) << 24);
        if (std::memcmp(data, baseline, 8) != 0 &&
            !(data[0] == 0 && data[1] == 0 && data[6] == 2 && data[7] == 0 &&
              !(offset & 1) &&
              ((offset >= kLedOffset && offset <= kLedOffset + kSectorSize - 2) ||
               (offset >= kLockOffset && offset <= kLockOffset + kSectorSize - 2))))
            throw std::runtime_error("TestDebug read outside reviewed sectors blocked");
    }
    KSP_NODE p = {};
    p.Property.Set = testDebug; p.Property.Id = selector;
    p.Property.Flags = KSPROPERTY_TYPE_SET | KSPROPERTY_TYPE_TOPOLOGY;
    p.NodeId = node;
    ULONG returned = 0;
    return ks->KsProperty(reinterpret_cast<PKSPROPERTY>(&p), sizeof(p),
                          const_cast<unsigned char*>(data), length, &returned);
}

Sector readOne(IKsControl* ks, DWORD node, unsigned base) {
    if (base != kLedOffset && base != kLockOffset)
        throw std::runtime_error("Unsupported sector read offset");
    Sector result = {};
    for (unsigned position = 0; position < kSectorSize; position += 2) {
        const unsigned offset = base + position;
        const std::array<unsigned char, 8> operation = {0, 0,
            static_cast<unsigned char>(offset), static_cast<unsigned char>(offset >> 8),
            static_cast<unsigned char>(offset >> 16), static_cast<unsigned char>(offset >> 24),
            2, 0};
        bool success = false;
        for (unsigned attempt = 0; attempt < 3 && !success; ++attempt) {
            if (SUCCEEDED(setReadAt(ks, node, 8, operation.data(), 8))) {
                unsigned char pair[2] = {};
                ULONG returned = 0;
                if (SUCCEEDED(get(ks, node, testDebug, 9, pair, 2, returned)) &&
                    returned == 2) {
                    result[position] = pair[0];
                    result[position + 1] = pair[1];
                    success = true;
                }
            }
            if (!success) Sleep(10);
        }
        if (!success)
            throw std::runtime_error("Flash read failed at offset " +
                                     std::to_string(offset));
    }
    return result;
}

Sector readTwice(const Nodes& nodes, unsigned base) {
    unsigned char mode[5] = {}, operation[8] = {};
    ULONG returned = 0;
    check(get(nodes.debug.Get(), nodes.debugId, testDebug, 7,
              mode, sizeof(mode), returned), "TestDebug mode GET");
    if (returned != sizeof(mode) ||
        std::any_of(mode, mode + sizeof(mode), [](unsigned char b) { return b != 0; }))
        throw std::runtime_error("TestDebug mode was not baseline zero");
    check(get(nodes.debug.Get(), nodes.debugId, testDebug, 8,
              operation, sizeof(operation), returned), "TestDebug operation GET");
    if (returned != sizeof(operation) ||
        std::any_of(operation, operation + sizeof(operation),
                    [](unsigned char b) { return b != 0; }))
        throw std::runtime_error("TestDebug operation was not baseline zero");
    const unsigned char readMode[5] = {0x80, 0, 0, 0, 0};
    auto restore = [&]() {
        check(setReadAt(nodes.debug.Get(), nodes.debugId, 8, operation, 8),
              "restore TestDebug operation");
        check(setReadAt(nodes.debug.Get(), nodes.debugId, 7, mode, 5),
              "restore TestDebug mode");
        unsigned char actualMode[5] = {}, actualOperation[8] = {};
        ULONG got = 0;
        check(get(nodes.debug.Get(), nodes.debugId, testDebug, 7,
                  actualMode, 5, got), "verify restored mode");
        if (got != 5 || std::memcmp(actualMode, mode, 5) != 0)
            throw std::runtime_error("TestDebug mode restoration mismatch");
        check(get(nodes.debug.Get(), nodes.debugId, testDebug, 8,
                  actualOperation, 8, got), "verify restored operation");
        if (got != 8 || std::memcmp(actualOperation, operation, 8) != 0)
            throw std::runtime_error("TestDebug operation restoration mismatch");
    };
    try {
        check(setReadAt(nodes.debug.Get(), nodes.debugId, 7, readMode, 5),
              "TestDebug read mode SET");
        unsigned char actualMode[5] = {};
        check(get(nodes.debug.Get(), nodes.debugId, testDebug, 7,
                  actualMode, 5, returned), "TestDebug read mode GET");
        if (returned != 5 || std::memcmp(actualMode, readMode, 5) != 0)
            throw std::runtime_error("TestDebug read mode was not accepted");
        auto first = readOne(nodes.debug.Get(), nodes.debugId, base);
        std::cout << "READ 0x" << std::hex << base << std::dec
                  << " pass 1/2 SHA-256 " << sha256(first) << "\n";
        auto second = readOne(nodes.debug.Get(), nodes.debugId, base);
        std::cout << "READ 0x" << std::hex << base << std::dec
                  << " pass 2/2 SHA-256 " << sha256(second) << "\n";
        restore();
        if (first != second)
            throw std::runtime_error("Two live sector reads differed");
        return first;
    } catch (...) {
        const HRESULT op = setReadAt(nodes.debug.Get(), nodes.debugId, 8, operation, 8);
        const HRESULT md = setReadAt(nodes.debug.Get(), nodes.debugId, 7, mode, 5);
        std::cerr << "Best-effort TestDebug restore: op=0x" << std::hex
                  << static_cast<unsigned>(op) << " mode=0x"
                  << static_cast<unsigned>(md) << std::dec << "\n";
        throw;
    }
}

std::array<unsigned char, 5> getLed(const PeripheralNode& node) {
    std::array<unsigned char, 5> value = {};
    ULONG returned = 0;
    check(get(node.ks.Get(), node.id, kPeripheral, 9,
              value.data(), static_cast<ULONG>(value.size()), returned),
          "Peripheral LED GET");
    if (returned != value.size())
        throw std::runtime_error("Peripheral LED GET was not five bytes");
    return value;
}

void setRuntimeLed(const PeripheralNode& node,
                   const std::array<unsigned char, 5>& wanted, bool forceSet) {
    const auto before = getLed(node);
    if (before == wanted && !forceSet) return;
    KSP_NODE p = {};
    p.Property.Set = kPeripheral; p.Property.Id = 9;
    p.Property.Flags = KSPROPERTY_TYPE_SET | KSPROPERTY_TYPE_TOPOLOGY;
    p.NodeId = node.id;
    ULONG returned = 0;
    check(node.ks->KsProperty(reinterpret_cast<PKSPROPERTY>(&p), sizeof(p),
          const_cast<unsigned char*>(wanted.data()),
          static_cast<ULONG>(wanted.size()), &returned), "Peripheral LED SET");
    if (getLed(node) != wanted)
        throw std::runtime_error("Peripheral LED SET did not read back the selected mode");
    std::cout << "RUNTIME_LED " << (wanted == kRuntimeAuto ? "auto" : kVariant)
              << " readback=" << hex(wanted.data(), wanted.size()) << "\n";
}

void putLe32(Package& package, size_t position, unsigned value) {
    for (unsigned i = 0; i < 4; ++i)
        package[position + i] = static_cast<unsigned char>(value >> (i * 8));
}
unsigned getLe32(const Package& package, size_t position) {
    unsigned value = 0;
    for (unsigned i = 0; i < 4; ++i)
        value |= unsigned(package[position + i]) << (i * 8);
    return value;
}
const char* packageHashFor(unsigned base, const std::string& sectorHash) {
    if (base == kLedOffset) {
        if (sectorHash == c920_embedded::stockLedHash) return kStockLedPackageHash;
        if (sectorHash == c920_embedded::blinkLedHash) return kBlinkLedPackageHash;
        if (sectorHash == c920_embedded::onLedHash) return kOnLedPackageHash;
        if (sectorHash == c920_embedded::offLedHash) return kOffLedPackageHash;
    }
    if (base == kLockOffset) {
        if (sectorHash == c920_embedded::stockLockHash) return kStockLockPackageHash;
        if (sectorHash == c920_embedded::patchedLockHash) return kPatchedLockPackageHash;
    }
    throw std::runtime_error("Unreviewed target sector or package blocked");
}

Package makePackage(unsigned base, const Sector& sector) {
    const auto sectorHash = sha256(sector);
    const char* expected = packageHashFor(base, sectorHash);
    Package package = {};
    putLe32(package, 0, static_cast<unsigned>(package.size()));
    putLe32(package, 4, base);
    putLe32(package, 8, 0);
    putLe32(package, 12, kSectorSize);
    package[16] = 4;
    package[17] = 'L'; package[18] = 'E'; package[19] = 'D';
    std::copy(sector.begin(), sector.end(), package.begin() + 32);
    if (getLe32(package, 0) != package.size() ||
        getLe32(package, 4) != base || getLe32(package, 8) != 0 ||
        getLe32(package, 12) != kSectorSize ||
        sha256(package) != expected)
        throw std::runtime_error("Scoped AIT package failed pinned SHA-256 check");
    return package;
}

HRESULT setAit(const AitNode& node, ULONG selector,
               const unsigned char* data, ULONG length) {
    const unsigned char prep[8] = {1, 0, 0, 0, 0, 0, 0, 0};
    const unsigned char burn[8] = {1, 1, 0, 1, 0, 0, 0, 0};
    if (!((selector == 3 && length == 32) ||
          (selector == 4 && length == 8 &&
           (std::memcmp(data, prep, 8) == 0 || std::memcmp(data, burn, 8) == 0))))
        throw std::runtime_error("Unreviewed AIT command blocked");
    KSP_NODE p = {};
    p.Property.Set = kAit; p.Property.Id = selector;
    p.Property.Flags = KSPROPERTY_TYPE_SET | KSPROPERTY_TYPE_TOPOLOGY;
    p.NodeId = node.id;
    ULONG returned = 0;
    return node.ks->KsProperty(reinterpret_cast<PKSPROPERTY>(&p), sizeof(p),
                               const_cast<unsigned char*>(data), length, &returned);
}

struct FirmwareStatusFailure : std::runtime_error {
    using std::runtime_error::runtime_error;
};

std::array<unsigned char, 8> aitStatus(const AitNode& node) {
    std::array<unsigned char, 8> status = {};
    ULONG returned = 0;
    check(get(node.ks.Get(), node.id, kAit, 5, status.data(),
              static_cast<ULONG>(status.size()), returned), "AIT status GET");
    if (returned != status.size())
        throw std::runtime_error("AIT status was not eight bytes");
    if (status[0] == 0x82)
        throw FirmwareStatusFailure("Camera reported firmware burn failure 0x82");
    if (status[0] != 0)
        throw FirmwareStatusFailure("Firmware status is uncertain; no burn retry");
    return status;
}

class OneProcess {
public:
    OneProcess() {
        handle_ = CreateMutexW(nullptr, FALSE, L"Global\\C920Unified046D082DFlashProtocol");
        if (!handle_)
            throw std::runtime_error("Could not create C920 protocol mutex, Win32=" +
                                     std::to_string(GetLastError()));
        const DWORD wait = WaitForSingleObject(handle_, 0);
        if (wait != WAIT_OBJECT_0 && wait != WAIT_ABANDONED) {
            CloseHandle(handle_); handle_ = nullptr;
            throw std::runtime_error("Another C920 unified flasher owns the protocol mutex");
        }
    }
    ~OneProcess() {
        if (handle_) { ReleaseMutex(handle_); CloseHandle(handle_); }
    }
    OneProcess(const OneProcess&) = delete;
    OneProcess& operator=(const OneProcess&) = delete;
private:
    HANDLE handle_ = nullptr;
};

std::string utf8(const std::wstring& text) {
    const int size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS,
        text.data(), static_cast<int>(text.size()), nullptr, 0, nullptr, nullptr);
    if (size <= 0) throw std::runtime_error("Could not encode physical camera instance ID");
    std::string result(static_cast<size_t>(size), '\0');
    if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(),
            static_cast<int>(text.size()), result.data(), size, nullptr, nullptr) != size)
        throw std::runtime_error("Physical camera instance ID encoding changed");
    return result;
}

std::string physicalInstance() {
    const auto physical = c920_device_identity::findPhysicalCamera();
    return utf8(c920_device_identity::upper(physical.id));
}

std::filesystem::path defaultStateDir(const std::string& instance) {
    const DWORD needed = GetEnvironmentVariableW(L"LOCALAPPDATA", nullptr, 0);
    if (needed < 2 || needed > 32767)
        throw std::runtime_error("LOCALAPPDATA is missing; pass --state-dir PATH");
    std::wstring path(needed, L'\0');
    const DWORD got = GetEnvironmentVariableW(L"LOCALAPPDATA", path.data(), needed);
    if (got != needed - 1)
        throw std::runtime_error("LOCALAPPDATA changed while reading it");
    path.resize(got);
    const auto idHash = sha256(reinterpret_cast<const unsigned char*>(instance.data()),
                               instance.size());
    return std::filesystem::path(path) / L"C920Unified" /
           std::wstring(idHash.begin(), idHash.begin() + 20) /
           kVariantWide;
}

std::string boundedText(const std::filesystem::path& path, size_t maxBytes) {
    const auto size = std::filesystem::file_size(path);
    if (size > maxBytes) throw std::runtime_error("State file exceeds size limit");
    std::ifstream input(path, std::ios::binary);
    if (!input) throw std::runtime_error("Could not read state file");
    std::string result((std::istreambuf_iterator<char>(input)),
                        std::istreambuf_iterator<char>());
    if (input.bad() || result.size() != size)
        throw std::runtime_error("State file read failed");
    return result;
}

void appendDurable(const std::filesystem::path& path, const std::string& line) {
    HANDLE handle = CreateFileW(path.c_str(), FILE_APPEND_DATA, 0, nullptr,
                                OPEN_EXISTING,
                                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH,
                                nullptr);
    if (handle == INVALID_HANDLE_VALUE)
        throw std::runtime_error("Could not open transaction journal, Win32=" +
                                 std::to_string(GetLastError()));
    DWORD written = 0;
    const bool success = WriteFile(handle, line.data(),
        static_cast<DWORD>(line.size()), &written, nullptr) &&
        written == line.size() && FlushFileBuffers(handle);
    CloseHandle(handle);
    if (!success) throw std::runtime_error("Could not durably append transaction journal");
}

Sector readSavedSector(const std::filesystem::path& path) {
    if (std::filesystem::file_size(path) != kSectorSize)
        throw std::runtime_error("Saved sector is not 4096 bytes");
    Sector sector = {};
    std::ifstream input(path, std::ios::binary);
    input.read(reinterpret_cast<char*>(sector.data()), sector.size());
    if (!input || input.gcount() != static_cast<std::streamsize>(sector.size()))
        throw std::runtime_error("Could not read saved sector");
    return sector;
}

class State {
public:
    State(std::filesystem::path directory, const std::string& instance)
        : directory_(std::move(directory)), instance_(instance),
          pending_(directory_ / L"pending.log") {
        std::filesystem::create_directories(directory_);
    }
    const std::filesystem::path& directory() const { return directory_; }
    bool pendingExists() const { return std::filesystem::exists(pending_); }
    std::string pendingText() const {
        if (!pendingExists()) throw std::runtime_error("No pending flash transaction");
        const auto text = boundedText(pending_, 131072);
        const std::string prefix = std::string("BEGIN variant=") + kVariant +
            " device_id_utf8_hex=" +
            hex(reinterpret_cast<const unsigned char*>(instance_.data()),
                instance_.size()) + " ";
        if (text.rfind(prefix, 0) != 0)
            throw std::runtime_error("Pending journal belongs to another camera or build");
        return text;
    }
    void archiveCompleted() {
        if (!pendingExists()) return;
        const auto text = pendingText();
        if (text.find("\nDONE\n") == std::string::npos)
            throw std::runtime_error("Incomplete transaction found; use recover");
        archive();
    }
    void begin(const char* action, bool backupsEnabled) {
        if (pendingExists()) throw std::runtime_error("Pending transaction already exists");
        const std::string line = std::string("BEGIN variant=") + kVariant +
            " device_id_utf8_hex=" +
            hex(reinterpret_cast<const unsigned char*>(instance_.data()),
                instance_.size()) + " action=" + action +
            " backups=" + (backupsEnabled ? "1" : "0") + "\n";
        writeDurable(pending_, reinterpret_cast<const unsigned char*>(line.data()),
                     line.size());
    }
    void append(const std::string& line) {
        if (line.empty() || line.back() != '\n' || line.find('\n') != line.size() - 1)
            throw std::runtime_error("Invalid journal event format");
        appendDurable(pending_, line);
    }
    void finish() {
        append("DONE\n");
        archive();
    }
    void saveStockBackups(const Sector& led, const Sector& lock) {
        ensureBackup(L"stock-led.bin", led, c920_embedded::stockLedHash);
        ensureBackup(L"stock-lock.bin", lock, c920_embedded::stockLockHash);
    }
    void checkExistingBackups() const {
        checkBackupIfExists(L"stock-led.bin", c920_embedded::stockLedHash);
        checkBackupIfExists(L"stock-lock.bin", c920_embedded::stockLockHash);
    }
private:
    void archive() {
        FILETIME now = {};
        GetSystemTimeAsFileTime(&now);
        const unsigned long long ticks =
            (static_cast<unsigned long long>(now.dwHighDateTime) << 32) |
            now.dwLowDateTime;
        const auto history = directory_ / L"history";
        std::filesystem::create_directories(history);
        const auto destination = history / (L"transaction-" +
            std::to_wstring(ticks) + L".log");
        std::filesystem::rename(pending_, destination);
        std::cout << "JOURNAL " << destination.string() << "\n";
    }
    void checkBackupIfExists(const wchar_t* name, const char* expected) const {
        const auto path = directory_ / name;
        if (!std::filesystem::exists(path)) return;
        if (sha256(readSavedSector(path)) != expected)
            throw std::runtime_error("Existing stock backup differs from pinned sector");
    }
    void ensureBackup(const wchar_t* name, const Sector& sector, const char* expected) {
        if (sha256(sector) != expected)
            throw std::runtime_error("Live stock sector did not match backup pin");
        const auto path = directory_ / name;
        if (std::filesystem::exists(path)) {
            if (readSavedSector(path) != sector)
                throw std::runtime_error("Existing backup differs from live stock sector");
            return;
        }
        writeDurable(path, sector.data(), sector.size());
        if (readSavedSector(path) != sector)
            throw std::runtime_error("Durable sector backup reread differed");
        std::cout << "BACKUP " << path.string() << " SHA-256 " << expected << "\n";
    }
    std::filesystem::path directory_;
    std::string instance_;
    std::filesystem::path pending_;
};

std::string offsetText(unsigned offset) {
    if (offset == kLedOffset) return "0x20000";
    if (offset == kLockOffset) return "0x21000";
    throw std::runtime_error("Unsupported flash sector offset");
}

bool wasBurnRequested(const std::string& journal, unsigned offset) {
    return journal.find("BURN_REQUESTED sector=" + offsetText(offset) + " ") !=
           std::string::npos;
}
bool wasVerified(const std::string& journal, unsigned offset,
                 const std::string& hash) {
    return journal.find("VERIFIED sector=" + offsetText(offset) +
                        " sha256=" + hash + "\n") != std::string::npos;
}

void flashSector(Camera& camera, State& state, const std::string& instance,
                 unsigned offset, const Sector& expectedBefore,
                 const Sector& target) {
    if (offset != kLedOffset && offset != kLockOffset)
        throw std::runtime_error("Unreviewed flash sector blocked");
    const auto targetHash = sha256(target);
    const Package package = makePackage(offset, target);
    const auto packageHash = sha256(package);
    const auto actual = readTwice(camera.nodes, offset);
    if (actual != expectedBefore)
        throw std::runtime_error("Live sector changed since transaction preflight");
    if (actual == target) return;
    if (physicalInstance() != instance)
        throw std::runtime_error("Physical C920 instance changed before flash SET");
    state.append("PREPARED sector=" + offsetText(offset) + " before=" +
                 sha256(actual) + " target=" + targetHash +
                 " package=" + packageHash + "\n");
    const unsigned char prep[8] = {1, 0, 0, 0, 0, 0, 0, 0};
    const unsigned char burn[8] = {1, 1, 0, 1, 0, 0, 0, 0};
    check(setAit(camera.ait, 4, prep, 8), "AIT upload preparation SET");
    Sleep(2000);
    aitStatus(camera.ait);
    state.append("UPLOAD_STARTED sector=" + offsetText(offset) + "\n");
    for (size_t block = 0; block < 129; ++block) {
        // A failed SET has ambiguous delivery. Never automatically repeat it.
        check(setAit(camera.ait, 3, package.data() + block * 32, 32),
              "AIT package chunk SET");
    }
    state.append("UPLOAD_COMPLETE sector=" + offsetText(offset) + "\n");
    aitStatus(camera.ait);
    state.append("BURN_REQUESTED sector=" + offsetText(offset) +
                 " target=" + targetHash + "; no automatic retry\n");
    const HRESULT burnResult = setAit(camera.ait, 4, burn, 8); // exactly once
    try {
        state.append("BURN_SET_HRESULT sector=" + offsetText(offset) + " value=" +
                     std::to_string(static_cast<unsigned>(burnResult)) + "\n");
    } catch (const std::exception& e) {
        std::cerr << "Journal warning after burn: " << e.what() << "\n";
    }
    Sleep(10000);
    const ULONGLONG deadline = GetTickCount64() + 120000;
    std::string last = "no post-burn readback yet";
    for (unsigned attempt = 1;; ++attempt) {
        bool statusReady = false;
        try { aitStatus(camera.ait); statusReady = true; }
        catch (const FirmwareStatusFailure&) { throw; }
        catch (const std::exception& e) { last = e.what(); }
        if (statusReady) {
            bool exactReadback = false;
            try {
                const auto after = readTwice(camera.nodes, offset);
                exactReadback = after == target;
                if (!exactReadback) last = "sector readback did not match target";
            } catch (const std::exception& e) { last = e.what(); }
            if (exactReadback) {
                state.append("VERIFIED sector=" + offsetText(offset) +
                             " sha256=" + targetHash + "\n");
                std::cout << "FLASH_VERIFIED sector=" << offsetText(offset)
                          << " sha256=" << targetHash << "\n";
                return;
            }
        }
        std::cerr << "VERIFY_WAIT sector=" << offsetText(offset)
                  << " attempt=" << attempt << " reason=" << last << "\n";
        if (GetTickCount64() >= deadline)
            throw std::runtime_error("Post-burn sector uncertain; no automatic burn retry");
        Sleep(5000);
    }
}

void showStatus(Camera& camera) {
    const auto led = readTwice(camera.nodes, kLedOffset);
    const auto lock = readTwice(camera.nodes, kLockOffset);
    const auto ledHash = sha256(led), lockHash = sha256(lock);
    const char* ledState = ledHash == c920_embedded::stockLedHash ? "auto/stock" :
        ledHash == c920_embedded::blinkLedHash ? "blink" :
        ledHash == c920_embedded::onLedHash ? "on" :
        ledHash == c920_embedded::offLedHash ? "off" : "unknown";
    const char* lockState = lockHash == c920_embedded::stockLockHash ? "stock" :
        lockHash == c920_embedded::patchedLockHash ? "guard-patched" : "unknown";
    std::cout << "LED_SECTOR " << ledState << " sha256=" << ledHash << "\n"
              << "GUARD_SECTOR " << lockState << " sha256=" << lockHash << "\n";
    try {
        const auto node = Camera::findPeripheral(camera.topology.Get());
        const auto runtime = getLed(node);
        const char* runtimeName = runtime == kRuntimeOff ? "off" :
            runtime == kRuntimeOn ? "on" :
            runtime == kRuntimeBlink ? "blink" :
            runtime == kRuntimeAuto ? "auto" : "unknown";
        std::cout << "RUNTIME_LED " << runtimeName
                  << " bytes=" << hex(runtime.data(), runtime.size()) << "\n";
    } catch (const std::exception& e) {
        std::cout << "RUNTIME_LED unavailable=" << e.what() << "\n";
    }
    std::cout << "NOTE flash hashes do not prove the running RAM guard is active; "
                 "replug after apply\n";
}

struct RuntimeAfterVerifiedFailure : std::runtime_error {
    using std::runtime_error::runtime_error;
};
struct FinalizationAfterVerifiedFailure : std::runtime_error {
    using std::runtime_error::runtime_error;
};

void finalizeVerifiedFlash(Camera& camera, State& state,
                          const std::array<unsigned char, 5>& wanted) {
    std::string journalProblem;
    try { state.append("FLASH_SECTORS_VERIFIED\n"); }
    catch (const std::exception& e) { journalProblem = e.what(); }
    std::string runtimeProblem;
    try {
        const auto node = Camera::findPeripheral(camera.topology.Get());
        // A fresh SET is required after both burns, even when GET was already
        // showing the selected mode before the first burn.
        setRuntimeLed(node, wanted, true);
    } catch (const std::exception& e) { runtimeProblem = e.what(); }
    if (!journalProblem.empty())
        throw FinalizationAfterVerifiedFailure(
            "journal=" + journalProblem +
            (runtimeProblem.empty() ? "; runtime LED verified" :
             "; runtime LED=" + runtimeProblem));
    try {
        state.append(runtimeProblem.empty() ?
                     "RUNTIME_LED_VERIFIED\n" : "RUNTIME_LED_UNCONFIRMED\n");
        state.finish();
    } catch (const std::exception& e) {
        throw FinalizationAfterVerifiedFailure(e.what());
    }
    if (!runtimeProblem.empty()) throw RuntimeAfterVerifiedFailure(runtimeProblem);
}

void printApplyReplug() {
    std::cout << "REPLUG_REQUIRED_FOR_LOCK: unplug and reconnect the camera to load the new guard\n";
#if C920_LED_PROFILE == 2
    std::cout << "OFF_WITH_GUARD: after replug the indicator stays Off and normal LED XU SET"
                 " cannot turn it On until restore and another replug\n";
#endif
}

void apply(Camera& camera, State& state, const std::string& instance,
           bool backupEnabled) {
    if (state.pendingExists()) {
        const auto journal = state.pendingText();
        if (journal.find("\nDONE\n") == std::string::npos) {
            const auto targetLed = targetLedSector();
            const auto targetLock = targetLockSector();
            const bool ledBurnRequired = targetLed != c920_embedded::stockLed;
            const bool exactPriorApply =
                journal.find(" action=apply backups=") != std::string::npos &&
                wasBurnRequested(journal, kLockOffset) &&
                (!ledBurnRequired ||
                 (wasBurnRequested(journal, kLedOffset) &&
                  wasVerified(journal, kLedOffset, sha256(targetLed)))) &&
                wasVerified(journal, kLockOffset, sha256(targetLock));
            if (!exactPriorApply)
                throw std::runtime_error("Incomplete transaction found; use recover");
            const auto liveLed = readTwice(camera.nodes, kLedOffset);
            const auto liveLock = readTwice(camera.nodes, kLockOffset);
            if (liveLed != targetLed || liveLock != targetLock)
                throw std::runtime_error("Pending apply does not match both verified target sectors; use recover");
            finalizeVerifiedFlash(camera, state, kRuntimeLed); // no burn
            std::cout << "APPLIED_FLASH_VERIFIED resumed final LED check; no burn sent\n";
            printApplyReplug();
            return;
        }
    }
    state.archiveCompleted();
    const auto liveLed = readTwice(camera.nodes, kLedOffset);
    const auto liveLock = readTwice(camera.nodes, kLockOffset);
    const auto targetLed = targetLedSector();
    const auto targetLock = targetLockSector();
    if (liveLed == targetLed && liveLock == targetLock) {
        try { setRuntimeLed(camera.peripheral, kRuntimeLed, false); }
        catch (const std::exception& e) { throw RuntimeAfterVerifiedFailure(e.what()); }
        std::cout << "ALREADY_PATCHED; no burn sent\n";
        printApplyReplug();
        return;
    }
    if (liveLed != c920_embedded::stockLed ||
        liveLock != c920_embedded::stockLock)
        throw std::runtime_error("Apply requires both exact stock sectors; use restore/recover for mixed state");
    state.checkExistingBackups();
    if (backupEnabled) state.saveStockBackups(liveLed, liveLock);
    // The guard is flashed first. Set the visible runtime LED before it can
    // ever be activated by a later physical replug.
    setRuntimeLed(camera.peripheral, kRuntimeLed, false);
    state.begin("apply", backupEnabled);
    flashSector(camera, state, instance, kLockOffset, liveLock, targetLock);
    flashSector(camera, state, instance, kLedOffset, liveLed, targetLed);
    finalizeVerifiedFlash(camera, state, kRuntimeLed);
    std::cout << "APPLIED_FLASH_VERIFIED runtime_led=" << kVariant << "\n";
    printApplyReplug();
}

void restore(Camera& camera, State& state, const std::string& instance) {
    state.archiveCompleted();
    const auto liveLed = readTwice(camera.nodes, kLedOffset);
    const auto liveLock = readTwice(camera.nodes, kLockOffset);
    targetLedSector();
    const auto targetLock = targetLockSector();
    if (!isKnownLedSector(liveLed) ||
        (liveLock != c920_embedded::stockLock && liveLock != targetLock))
        throw std::runtime_error("Restore found an unknown sector; use recover with its pending journal");
    state.checkExistingBackups();
    if (liveLed == c920_embedded::stockLed &&
        liveLock == c920_embedded::stockLock) {
        std::cout << "ALREADY_ORIGINAL; no burn sent\n";
        return;
    }
    state.begin("restore", false);
    if (liveLock != c920_embedded::stockLock)
        flashSector(camera, state, instance, kLockOffset,
                    liveLock, c920_embedded::stockLock);
    if (liveLed != c920_embedded::stockLed)
        flashSector(camera, state, instance, kLedOffset,
                    liveLed, c920_embedded::stockLed);
    finalizeVerifiedFlash(camera, state, kRuntimeAuto);
    std::cout << "RESTORED_FLASH_VERIFIED\n"
              << "REPLUG_REQUIRED_FOR_STOCK_RUNTIME: unplug and reconnect the camera\n";
}

void recover(Camera& camera, State& state, const std::string& instance) {
    if (!state.pendingExists())
        throw std::runtime_error("No incomplete transaction; use restore for a completed patch");
    const auto journal = state.pendingText();
    if (journal.find("\nDONE\n") != std::string::npos)
        throw std::runtime_error("Transaction already completed; use restore");
    state.checkExistingBackups();
    const auto liveLed = readTwice(camera.nodes, kLedOffset);
    const auto liveLock = readTwice(camera.nodes, kLockOffset);
    targetLedSector();
    const auto targetLock = targetLockSector();
    const bool restoring = journal.find(" action=restore backups=") != std::string::npos;
    if (liveLed != c920_embedded::stockLed &&
        !(restoring && isKnownLedSector(liveLed)) &&
        !wasBurnRequested(journal, kLedOffset))
        throw std::runtime_error("LED sector lacks prior burn-request evidence");
    if (liveLock != c920_embedded::stockLock &&
        !(restoring && liveLock == targetLock) &&
        !wasBurnRequested(journal, kLockOffset))
        throw std::runtime_error("Guard sector lacks prior burn-request evidence");
    state.append("RECOVERY_STARTED\n");
    if (liveLock != c920_embedded::stockLock)
        flashSector(camera, state, instance, kLockOffset,
                    liveLock, c920_embedded::stockLock);
    if (liveLed != c920_embedded::stockLed)
        flashSector(camera, state, instance, kLedOffset,
                    liveLed, c920_embedded::stockLed);
    finalizeVerifiedFlash(camera, state, kRuntimeAuto);
    std::cout << "RECOVERED_FLASH_VERIFIED\n"
              << "REPLUG_REQUIRED_FOR_STOCK_RUNTIME: unplug and reconnect the camera\n";
}

void selfTest(bool verbose) {
    checkEmbedded();
    const auto led = targetLedSector();
    isKnownLedSector(led);
    const auto lock = targetLockSector();
    const auto stockLedPackage = makePackage(kLedOffset, c920_embedded::stockLed);
    const auto targetLedPackage = makePackage(kLedOffset, led);
    const auto stockLockPackage = makePackage(kLockOffset, c920_embedded::stockLock);
    const auto targetLockPackage = makePackage(kLockOffset, lock);
    if (sha256(targetLedPackage) != kTargetLedPackageHash)
        throw std::runtime_error("Selected profile package SHA-256 mismatch");
    if (verbose)
        std::cout << "SELF_TEST variant=" << kVariant << " stock_led="
                  << sha256(c920_embedded::stockLed) << " target_led=" << sha256(led)
                  << " stock_guard=" << sha256(c920_embedded::stockLock)
                  << " target_guard=" << sha256(lock) << "\n"
                  << "PACKAGES " << sha256(stockLedPackage) << ' '
                  << sha256(targetLedPackage) << ' ' << sha256(stockLockPackage)
                  << ' ' << sha256(targetLockPackage) << "\n";
}
} // namespace

int wmain(int argc, wchar_t** argv) {
    if (argc < 2) {
        std::cerr << "Usage: c920_led_" << kVariant
                  << " status|apply|restore|recover [--i-dont-care-about-a-brick]"
                     " [--state-dir PATH]\n"
                  << "       c920_led_" << kVariant << " self-test\n";
        return 2;
    }
    const std::wstring action(argv[1]);
    if (action != L"status" && action != L"apply" && action != L"restore" &&
        action != L"recover" && action != L"self-test") {
        std::cerr << "Unknown command; use status, apply, restore, or recover\n";
        return 2;
    }
    bool backupEnabled = true;
    std::filesystem::path stateOverride;
    for (int i = 2; i < argc; ++i) {
        const std::wstring argument(argv[i]);
        if (argument == L"--i-dont-care-about-a-brick") backupEnabled = false;
        else if (argument == L"--state-dir" && i + 1 < argc)
            stateOverride = std::filesystem::absolute(argv[++i]);
        else {
            std::cerr << "Unknown or incomplete option\n";
            return 2;
        }
    }
    try {
        selfTest(action == L"self-test"); // pins checked before device access
        if (action == L"self-test") return 0;
        OneProcess processLock; // includes TestDebug read-mode SETs
        const auto instance = physicalInstance();
        Camera camera(action != L"status", action == L"apply");
        if (action == L"status") {
            showStatus(camera);
            return 0;
        }
        const auto statePath = stateOverride.empty() ?
            defaultStateDir(instance) : stateOverride;
        State state(statePath, instance);
        std::cout << "STATE_DIR " << state.directory().string() << "\n";
        if (action == L"apply") {
            if (!backupEnabled)
                std::cout << "BACKUPS_DISABLED: embedded pinned stock sectors remain available"
                             " for restore/recover\n";
            apply(camera, state, instance, backupEnabled);
        } else if (action == L"restore") {
            restore(camera, state, instance);
        } else {
            recover(camera, state, instance);
        }
        return 0;
    } catch (const RuntimeAfterVerifiedFailure& e) {
        std::cerr << "FLASH_VERIFIED_RUNTIME_LED_UNCONFIRMED " << e.what() << "\n"
                  << "REPLUG_REQUIRED: camera must reload firmware from flash\n";
        return 3;
    } catch (const FinalizationAfterVerifiedFailure& e) {
        std::cerr << "FLASH_VERIFIED_FINALIZATION_UNCONFIRMED " << e.what() << "\n"
                  << "REPLUG_REQUIRED: camera must reload firmware from flash\n";
        return 3;
    } catch (const std::exception& e) {
        std::cerr << "ERROR " << e.what() << "\n";
        return 1;
    }
}
