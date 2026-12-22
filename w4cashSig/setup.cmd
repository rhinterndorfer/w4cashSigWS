@echo off
reg add "HKCU\Software\w4cash\w4cashSig" /v Port /t REG_DWORD /d 8085 /f
netsh http add urlacl url=http://+:8085/Temporary_Listen_Addresses/w4cashSig/ user=everyone
netsh http add urlacl url=http://+:8085/Temporary_Listen_Addresses/w4cashSig/ user=jeder