# SeDebugPrivilege2System
## 1. Overview
This project is inspired by [decoder-it/psgetsystem](https://github.com/decoder-it/psgetsystem), a *PowerShell* proof of concept that uses embedded *C#* to create processes under a different parent process.

**SeDebugPrivilege2System** reworks this approach as a standalone *C#* console application, introducing:
- Automatic selection of a `winlogon.exe` process.
- Default execution of `cmd.exe` when no executable is specified.
- Native *Windows API* integration through *C# P/Invoke*.
- Conventional command-line argument parsing.

The underlying privilege-escalation technique remains based on Windows parent process attribute inheritance.

> [!CAUTION]
> **Disclaimer**: This project is intended exclusively for educational purposes, *Windows* internals research, and authorized security testing in isolated lab environments.
>
> DO NOT USE IT ON SYSTEMS WITHOUT EXPLICIT AUTHORIZATION!


### 1.1. Usage
```powershell
# SeDebugPrivilege2System.exe [executable] [arguments...]
# start the default shell (cmd.exe)
.\SeDebugPrivilege2System.exe
# start another shell (powershell.exe)
.\SeDebugPrivilege2System.exe C:\Windows\System32\cmd.exe /c powershell.exe
```

## 2. Explanation
Windows assigns security privileges to access tokens to control which operations a process can perform. One particularly powerful privilege is `SeDebugPrivilege`, which can allow a process to obtain access to other processes regardless of their *DACLs*.

This project explores how that privilege can be combined with Windows process creation mechanisms to investigate privilege escalation to `NT AUTHORITY\SYSTEM`.

> [!NOTE]
> **Limitations**: This is an experimental proof of concept, not a production-ready security tool.
> 
> Its behavior depends on *Windows* versions, process security descriptors, token permissions, and additional process protection mechanisms. In particular, *Protected Processes and Protected Process Light (PPL)* impose restrictions that `SeDebugPrivilege` alone does not bypass.

## References
1. [Github - PSGetSystem](https://github.com/decoder-it/psgetsystem)
2. [Decoder's Blog - Getting SYSTEM](https://decoder.cloud/2018/02/02/getting-system)
3. [Microsoft - Process Security and Access Rights](https://learn.microsoft.com/en-us/windows/win32/procthread/process-security-and-access-rights)
4. [Microsoft - UpdateProcThreadAttribute](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute)
5. [Microsoft - CreateProcessW](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessw)
6. [MITRE ATT&CK - Parent PID Spoofing (T1134.004)](https://attack.mitre.org/techniques/T1134/004/)

## Acknowledgements
As mentioned before, this project is inspired by [decoder-it/psgetsystem](https://github.com/decoder-it/psgetsystem).

> If you believe this repository misrepresents, improperly credits, or otherwise treats the original authors' work unfairly, please contact me. I appreciate feedback and will gladly address any attribution or licensing concerns.
