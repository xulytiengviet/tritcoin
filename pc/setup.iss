[Setup]
AppId=TritCoinPC-Testnet
AppName=TritCoin PC Testnet
AppVersion=0.1.0
DefaultDirName={localappdata}\Programs\TritCoinPC
DefaultGroupName=TritCoin PC Testnet
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=../dist
OutputBaseFilename=TritCoin-PC-Testnet-0.1.0-x64-Setup
Compression=lzma2
SolidCompression=yes
UninstallDisplayIcon={app}\TritCoin.exe
[Files]
Source: "../package/*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
[Icons]
Name: "{group}\TritCoin"; Filename: "{app}\TritCoin.exe"
Name: "{group}\Testnet Faucet"; Filename: "{app}\testnet.html"
[Run]
Filename: "{app}\TritCoin.exe"; Description: "Open TritCoin local testnet"; Flags: nowait postinstall skipifsilent
