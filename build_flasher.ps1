$ErrorActionPreference = 'Stop'
$vcRoot = 'C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Tools\MSVC\14.44.35207'
$sdkRoot = 'C:\Program Files (x86)\Windows Kits\10'
$sdkVersion = '10.0.26100.0'
$env:INCLUDE = "$vcRoot\include;$sdkRoot\Include\$sdkVersion\ucrt;$sdkRoot\Include\$sdkVersion\shared;$sdkRoot\Include\$sdkVersion\um;$sdkRoot\Include\$sdkVersion\winrt"
$env:LIB = "$vcRoot\lib\x64;$sdkRoot\Lib\$sdkVersion\ucrt\x64;$sdkRoot\Lib\$sdkVersion\um\x64"

Push-Location $PSScriptRoot
try {
    $compiler = "$vcRoot\bin\Hostx64\x64\cl.exe"
    $libraries = @('ole32.lib', 'oleaut32.lib', 'strmiids.lib', 'uuid.lib', 'bcrypt.lib', 'setupapi.lib', 'cfgmgr32.lib')
    $profiles = @(
        @{ Id = 0; Name = 'blink' },
        @{ Id = 1; Name = 'on' },
        @{ Id = 2; Name = 'off' },
        @{ Id = 3; Name = 'auto' }
    )
    foreach ($profile in $profiles) {
        $definition = "/DC920_LED_PROFILE=$($profile.Id)"
        $output = "/Fe:c920_led_$($profile.Name).exe"
        & $compiler /nologo /std:c++17 /EHsc /W4 /WX /O2 /MT $definition c920_unified.cpp $output /link $libraries
        if ($LASTEXITCODE -ne 0) { throw "$($profile.Name) build failed." }
    }
} finally {
    Pop-Location
}
