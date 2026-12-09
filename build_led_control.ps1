$ErrorActionPreference = 'Stop'
$vcRoot = 'C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Tools\MSVC\14.44.35207'
$sdkRoot = 'C:\Program Files (x86)\Windows Kits\10'
$sdkVersion = '10.0.26100.0'
$env:INCLUDE = "$vcRoot\include;$sdkRoot\Include\$sdkVersion\ucrt;$sdkRoot\Include\$sdkVersion\shared;$sdkRoot\Include\$sdkVersion\um;$sdkRoot\Include\$sdkVersion\winrt"
$env:LIB = "$vcRoot\lib\x64;$sdkRoot\Lib\$sdkVersion\ucrt\x64;$sdkRoot\Lib\$sdkVersion\um\x64"
Push-Location $PSScriptRoot
try {
    & "$vcRoot\bin\Hostx64\x64\cl.exe" /nologo /std:c++17 /EHsc /W4 /O2 c920_led_control.cpp /Fe:c920_led_control.exe /link ole32.lib oleaut32.lib strmiids.lib uuid.lib
    if ($LASTEXITCODE -ne 0) { throw 'C920 LED control compilation failed.' }
} finally { Pop-Location }
