@echo off
reg delete "HKCU\Software\w4cash\w4cashSig" /f
netsh http delete urlacl url=http://+:8085/Temporary_Listen_Addresses/w4cashSig/