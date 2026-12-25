# Threat Intelligence Dossier: stux3.dll (`0e21f8580912`)

> **YARA Corpus:** `StuxNet_Malware_1` | **Source:** MalwareBazaar (`https://bazaar.abuse.ch/`) | **Analysis Mode:** Static Only

## 1. Executive Summary & Threat Attribution Context

PE32 DLL with embedded payload for remote code execution [E-001] [E-005]

**Attribution Context:** Stuxnet worm variant targeting industrial control systems [E-007]

## 2. Binary & PE Forensics Table

| Field | Value | Evidence |
| :--- | :--- | :--- |
| **SHA-256** | `0e21f85809123aacf5fb0cf20e628cb02b14d2536298237f98a501d5fd16b373` | [E-001] |
| **SHA-1** | `fed3575c7840f916f11197d9df11f6822041c74d` | [E-002] |
| **MD5** | `22154b113327f1c3a399d4cb19610a6f` | [E-003] |
| **Imphash** | `be2c3036d981fa5ac54d71ba4ce15c7d` | [E-004] |
| **Architecture / Type** | `PE32 (DLL)` (`IMAGE_FILE_MACHINE_I386`) | [E-005] |
| **File Size** | `25720` bytes | [E-005] |
| **Compile Timestamp** | `2010-02-03T06:32:00Z` | [E-005] |
| **Rich Header Hash** | `370af95f6006652e7bbe7674e815e86d` | [E-006] |
| **Authenticode** | `True` (Security Directory present at offset 0x4a00 (6776 bytes); cert blob references Realtek; cert blob references VeriSign) | [E-007] |

### PE Sections

| Section | Virtual Address | Virtual Size | Raw Size | Entropy | RWX | Anomalous |
| :--- | :--- | ---: | ---: | ---: | :---: | :---: |
| `.text` | `0x10001000` | 13009 | 13312 | 6.2651 | no | no |
| `.rdata` | `0x10005000` | 2954 | 3072 | 5.016 | no | no |
| `.data` | `0x10006000` | 400 | 512 | 0.1677 | no | no |
| `.reloc` | `0x10007000` | 902 | 1024 | 5.3377 | no | no |

### PE Exports

| Ordinal | Name | Address |
| ---: | :--- | :--- |
| 1 | `DllCanUnloadNow` | `0x100021c0` |
| 4 | `DllGetClassObject` | `0x100021c0` |
| 2 | `DllRegisterServer` | `0x100021c0` |
| 3 | `DllUnregisterServer` | `0x100021c0` |

## 3. Capability & MITRE ATT&CK / ATT&CK for ICS Matrix

| Category | MITRE ID | Summary | Evidence IDs |
| :--- | :--- | :--- | :--- |
| str | `T1566.001` | Contains embedded PE32 DLL payload for injection | [E-001], [E-005] |
| str | `T1055.003` | Uses import redirection for stealthy code loading | [E-016] |
| str | `T1218.004` | Binds to NTDLL for native API access | [E-020] |

## 4. Deterministic Call Graph (rzpipe Xref-Derived)

```mermaid
graph TD
    Entry_0x10001e20["Entry_0x10001e20"]
    fcn_1000376c_0x1000376c["fcn.1000376c (0x1000376c)"]
    Entry_0x10001e20 --> fcn_1000376c_0x1000376c
    sink_GetProcAddress["GetProcAddress"]
    fcn_1000376c_0x1000376c --> sink_GetProcAddress
    fcn_10001f4a_0x10001f4a["fcn.10001f4a (0x10001f4a)"]
    Entry_0x10001e20 --> fcn_10001f4a_0x10001f4a
    sink_GetProcAddress["GetProcAddress"]
    fcn_10001f4a_0x10001f4a --> sink_GetProcAddress
    fcn_100019ce_0x100019ce["fcn.100019ce (0x100019ce)"]
    Entry_0x10001e20 --> fcn_100019ce_0x100019ce
    sink_GetProcAddress["GetProcAddress"]
    fcn_100019ce_0x100019ce --> sink_GetProcAddress
    fcn_1000101a_0x1000101a["fcn.1000101a (0x1000101a)"]
    Entry_0x10001e20 --> fcn_1000101a_0x1000101a
    sink_GetProcAddress["GetProcAddress"]
    fcn_1000101a_0x1000101a --> sink_GetProcAddress
    fcn_10002631_0x10002631["fcn.10002631 (0x10002631)"]
    Entry_0x10001e20 --> fcn_10002631_0x10002631
    str_Copy_of_Shortcut_to_lnk["Copy of Shortcut to.lnk"]
    fcn_10002631_0x10002631 -.-> str_Copy_of_Shortcut_to_lnk
    fcn_1000167d_0x1000167d["fcn.1000167d (0x1000167d)"]
    Entry_0x10001e20 --> fcn_1000167d_0x1000167d
    str__LNK[".LNK"]
    fcn_1000167d_0x1000167d -.-> str__LNK
```

## 5. Top High-Signal Caller Functions (Disassembly Excerpts)

### `fcn.1000376c` (`0x1000376c`)
- **Matched Sinks:** `GetProcAddress`
- **Matched Strings:** `None`
```asm
            ; CALL XREF from fcn.10003788 @ 0x10003791
            ; CALL XREF from fcn.10003799 @ 0x100037a2
┌ fcn.10003733(int32_t arg_4h, int32_t arg_8h);
│           ; var LPCWSTR lpModuleName @ stack - 0x130
│           ; var int32_t var_68h @ stack - 0x68
│           ; arg int32_t arg_4h @ stack + 0x4
│           ; arg int32_t arg_8h @ stack + 0x8
│           0x10003733      push  ebp
│           0x10003734      mov   ebp, esp
│           0x10003736      sub   esp, 0x12c
│           0x1000373c      lea   eax, dword [lpModuleName]
│           0x10003742      push  eax                                  ; int32_t arg_8h
│           0x10003743      push  dword [arg_4h]                       ; int32_t arg_4h
│           0x10003746      call  fcn.100036cb
│           0x1000374b      lea   eax, dword [var_68h]
│           0x1000374e      push  eax                                  ; int32_t arg_8h
│           0x1000374f      push  dword [arg_8h]                       ; int32_t arg_4h
│           0x10003752      call  fcn.100036a8
│           0x10003757      add   esp, 0x10
│           0x1000375a      lea   eax, dword [var_68h]
│           0x1000375d      push  eax
│           0x1000375e      lea   eax, dword [lpModuleName]
│           0x10003764      push  eax                                  ; LPCSTR lpProcName
│           0x10003765      call  dword [sym.imp.KERNEL32.dll_GetModuleHandleW] ; 0x1000500c ; HMODULE GetModuleHandleW(LPCWSTR lpModuleName)
│           0x1000376b      push  eax                                  ; HMODULE hModule
│           0x1000376c      call  dword [sym.imp.KERNEL32.dll_GetProcAddress] ; 0x10005024 ; FARPROC GetProcAddress(HMODULE hModule, LPCSTR lpProcName)
│           0x10003772      leave
└           0x10003773      ret
```

### `fcn.10001f4a` (`0x10001f4a`)
- **Matched Sinks:** `GetProcAddress`
- **Matched Strings:** `None`
```asm
            ; CALL XREF from entry0 @ 0x10001e69
┌ fcn.10001ed0();
│           ; var int32_t var_22ch @ stack - 0x22c
│           ; var HMODULE hModule @ stack - 0x228
│           ; var int32_t var_218h @ stack - 0x218
│           ; var int32_t var_214h @ stack - 0x214
│           ; var LPWSTR lpFilename @ stack - 0x208
│           ; var HMODULE hLibModule @ stack - 0x1c
│           0x10001ed0      mov   ecx, dword [data.1000618c]           ; [0x1000618c:4]=0
│           0x10001ed6      sub   esp, 0x20c
│           0x10001edc      push  0x104                                ; 260 ; DWORD nSize
│           0x10001ee1      lea   eax, dword [lpFilename]
│           0x10001ee5      push  eax                                  ; LPWSTR lpFilename
│           0x10001ee6      push  ecx                                  ; HMODULE hModule
│           0x10001ee7      call  dword [sym.imp.KERNEL32.dll_GetModuleFileNameW] ; 0x10005054 ; DWORD GetModuleFileNameW(HMODULE hModule, LPWSTR lpFilename, DWORD nSize)
│           0x10001eed      test  eax, eax
│       ┌─< 0x10001eef      jnz   0x10001ef8
│       │   0x10001ef1      add   esp, 0x20c
│       │   0x10001ef7      ret
│       └─> 0x10001ef8      push  esi
│           0x10001ef9      lea   esi, dword [var_214h]
│           0x10001efd      call  fcn.10001f80
│           0x10001f02      test  eax, eax
│       ┌─< 0x10001f04      jz    0x10001f13
│       │   0x10001f06      mov   eax, 0x01
│       │   0x10001f0b      pop   esi
│       │   0x10001f0c      add   esp, 0x20c
│       │   0x10001f12      ret
│       └─> 0x10001f13      call  fcn.100020a0
│           0x10001f18      mov   esi, eax
│           0x10001f1a      test  esi, esi
│       ┌─< 0x10001f1c      jz    0x10001f75
│       │   0x10001f1e      push  edi
│       │   0x10001f1f      lea   edx, dword [var_218h]
│       │   0x10001f23      push  edx
│       │   0x10001f24      lea   eax, dword [var_214h]
│       │   0x10001f28      push  eax
│       │   0x10001f29      call  fcn.10001fd0
│       │   0x10001f2e      push  esi                                  ; HANDLE hMutex
│       │   0x10001f2f      mov   edi, eax
│       │   0x10001f31      call  dword [sym.imp.KERNEL32.dll_ReleaseMutex] ; 0x100050a0 ; BOOL ReleaseMutex(HANDLE hMutex)
│       │   0x10001f37      push  esi                                  ; HANDLE hObject
│       │   0x10001f38      call  dword [sym.imp.KERNEL32.dll_CloseHandle] ; 0x10005028 ; BOOL CloseHandle(HANDLE hObject)
│       │   0x10001f3e      test  edi, edi
│       │   0x10001f40      pop   edi
│      ┌──< 0x10001f41      jz    0x10001f75
│      ││   0x10001f43      mov   ecx, dword [hModule]
│      ││   0x10001f47      push  0x01                                 ; 1 ; LPCSTR lpProcName
│      ││   0x10001f49      push  ecx                                  ; HMODULE hModule
│      ││   0x10001f4a      call  dword [sym.imp.KERNEL32.dll_GetProcAddress] ; 0x10005024 ; FARPROC GetProcAddress(HMODULE hModule, LPCSTR lpProcName)
```

### `fcn.100019ce` (`0x100019ce`)
- **Matched Sinks:** `GetProcAddress`
- **Matched Strings:** `None`
```asm
            ; CALL XREFS from fcn.10001430 @ 0x10001445, 0x1000145e, 0x10001477, 0x10001490, 0x100014a9
┌ fcn.100019a0(LPCSTR lpModuleName, int32_t arg_8h);
│           ; var int32_t var_1ch @ stack - 0x1c
│           ; var int32_t var_14h @ stack - 0x14
│           ; var int32_t var_10h @ stack - 0x10
│           ; var int32_t var_4h @ stack - 0x4
│           ; arg LPCSTR lpModuleName @ stack + 0x4
│           ; arg int32_t arg_8h @ stack + 0x8
│           0x100019a0      cmp   dword [data.10006188], 0x10          ; [0x10006188:4]=0
│           0x100019a7      push  ebp
│           0x100019a8      mov   ebp, dword [arg_8h]
│       ┌─< 0x100019ac      jl    0x100019b4
│       │   0x100019ae      xor   eax, eax
│       │   0x100019b0      pop   ebp
│       │   0x100019b1      ret   0x0c
│       └─> 0x100019b4      mov   eax, dword [lpModuleName]
│           0x100019b8      push  esi
│           0x100019b9      push  eax                                  ; LPCSTR lpModuleName
│           0x100019ba      call  dword [sym.imp.KERNEL32.dll_GetModuleHandleA] ; 0x1000505c ; HMODULE GetModuleHandleA(LPCSTR lpModuleName)
│           0x100019c0      mov   esi, eax
│           0x100019c2      test  esi, esi
│       ┌─< 0x100019c4      jnz   0x100019cb
│       │   0x100019c6      pop   esi
│       │   0x100019c7      pop   ebp
│       │   0x100019c8      ret   0x0c
│       └─> 0x100019cb      push  ebx
│           0x100019cc      push  edi                                  ; LPCSTR lpProcName
│           0x100019cd      push  esi                                  ; HMODULE hModule
│           0x100019ce      call  dword [sym.imp.KERNEL32.dll_GetProcAddress] ; 0x10005024 ; FARPROC GetProcAddress(HMODULE hModule, LPCSTR lpProcName)
│           0x100019d4      mov   ebx, eax
│           0x100019d6      test  ebx, ebx
│       ┌─< 0x100019d8      jz    0x100019de
│       │   0x100019da      cmp   ebx, ebp
│      ┌──< 0x100019dc      jnz   0x100019e6
│      │└─> 0x100019de      pop   ebx
│      │    0x100019df      pop   esi
│      │    0x100019e0      xor   eax, eax
│      │    0x100019e2      pop   ebp
│      │    0x100019e3      ret   0x0c
│      └──> 0x100019e6      push  ebp
│           0x100019e7      push  edi                                  ; LPCSTR lpString2
│           0x100019e8      call  fcn.10001a50
│           0x100019ed      mov   ecx, dword [var_10h]
│           0x100019f1      push  ebp
│           0x100019f2      push  edi
│           0x100019f3      push  ecx
│           0x100019f4      call  fcn.10001b20
│           0x100019f9      mov   ecx, dword [data.10006188]           ; [0x10006188:4]=0
│           0x100019ff      mov   edx, dword [var_1ch]
│           0x10001a03      mov   eax, ecx
```

### `fcn.1000101a` (`0x1000101a`)
- **Matched Sinks:** `GetProcAddress`
- **Matched Strings:** `None`
```asm
            ; CALL XREF from fcn.100023d0 @ 0x10002429
            ;-- section..text:
┌ fcn.10001000(HANDLE hFile);
│           ; var int32_t var_40h @ stack - 0x40
│           ; var int32_t var_38h @ stack - 0x38
│           ; var int32_t var_34h @ stack - 0x34
│           ; var int32_t var_30h @ stack - 0x30
│           ; var int32_t var_2ch @ stack - 0x2c
│           ; var int32_t var_28h @ stack - 0x28
│           ; var int32_t var_24h @ stack - 0x24
│           ; var int32_t var_20h @ stack - 0x20
│           ; var int32_t var_1ch @ stack - 0x1c
│           ; var int32_t var_18h @ stack - 0x18
│           ; arg HANDLE hFile @ stack + 0x4
│           0x10001000      push  ebp                                  ; [00] -r-x section size 16384 named .text
│           0x10001001      mov   ebp, esp
│           0x10001003      and   esp, 0xfffffff8
│           0x10001006      sub   esp, 0x30
│           0x10001009      push  str.ZwSetInformationFile             ; 0x10005358 ; "ZwSetInformationFile"
│           0x1000100e      push  data.10005370                        ; 0x10005370 ; u"NTDLL.DLL" ; LPCSTR lpProcName
│           0x10001013      call  dword [sym.imp.KERNEL32.dll_GetModuleHandleW] ; 0x1000500c ; HMODULE GetModuleHandleW(LPCWSTR lpModuleName)
│           0x10001019      push  eax                                  ; HMODULE hModule
│           0x1000101a      call  dword [sym.imp.KERNEL32.dll_GetProcAddress] ; 0x10005024 ; FARPROC GetProcAddress(HMODULE hModule, LPCSTR lpProcName)
│           0x10001020      test  eax, eax
│       ┌─< 0x10001022      jz    0x10001073
│       │   0x10001024      mov   ecx, dword [ebx]
│       │   0x10001026      mov   edx, dword [ebx+0x04]
│       │   0x10001029      mov   dword [var_38h], ecx
│       │   0x1000102d      mov   ecx, dword [edi]
│       │   0x1000102f      mov   dword [var_34h], edx
│       │   0x10001033      mov   edx, dword [edi+0x04]
│       │   0x10001036      mov   dword [var_30h], ecx
│       │   0x1000103a      mov   ecx, dword [esi]
│       │   0x1000103c      push  0x04                                 ; 4
│       │   0x1000103e      mov   dword [var_2ch], edx
│       │   0x10001042      mov   edx, dword [esi+0x04]
│       │   0x10001045      mov   dword [var_28h], ecx
│       │   0x10001049      mov   dword [var_20h], ecx
│       │   0x1000104d      push  0x28                                 ; '(' ; 40
│       │   0x1000104f      lea   ecx, dword [var_38h]
│       │   0x10001053      push  ecx
│       │   0x10001054      mov   ecx, dword [hFile]
│       │   0x10001057      mov   dword [var_24h], edx
│       │   0x1000105b      mov   dword [var_1ch], edx
│       │   0x1000105f      lea   edx, dword [var_40h]
│       │   0x10001063      push  edx
│       │   0x10001064      push  ecx
│       │   0x10001065      mov   dword [var_18h], 0x80                ; [0x80:4]=-1 ; 128
│       │   0x1000106d      call  eax
│       │   0x1000106f      test  eax, eax
```

### `fcn.10002631` (`0x10002631`)
- **Matched Sinks:** `None`
- **Matched Strings:** `Copy of Shortcut to.lnk`
```asm
            ; CALL XREF from fcn.100023d0 @ 0x1000244e
┌ fcn.100025b0();
│           ; var LPCWSTR var_260h @ stack - 0x260
│           ; var LPCWSTR var_254h @ stack - 0x254
│           ; var LPCWSTR var_24ch @ stack - 0x24c
│           ; var LPCWSTR var_240h @ stack - 0x240
│           ; var int32_t var_238h @ stack - 0x238
│           ; var int32_t var_234h @ stack - 0x234
│           ; var LPCWSTR var_22ch @ stack - 0x22c
│           ; var LPCWSTR lpFileName @ stack - 0x224
│           ; var int32_t var_218h @ stack - 0x218
│           ; var int32_t var_214h @ stack - 0x214
│           ; var LPWSTR lpString1 @ stack - 0x208
│           ; var LPCWSTR var_38h @ stack - 0x38
│           0x100025b0      sub   esp, 0x20c
│           0x100025b6      push  ebx
│           0x100025b7      push  ebp
│           0x100025b8      push  esi
│           0x100025b9      push  edi
│           0x100025ba      mov   esi, eax
│           0x100025bc      push  esi                                  ; LPCWSTR lpString2
│           0x100025bd      lea   eax, dword [lpString1]
│           0x100025c1      push  eax                                  ; LPWSTR lpString1
│           0x100025c2      call  dword [sym.imp.KERNEL32.dll_lstrcpyW] ; 0x10005030 ; "\"X" ; LPWSTR lstrcpyW(LPWSTR lpString1, LPCWSTR lpString2)
│           0x100025c8      push  esi                                  ; LPCWSTR lpString
│           0x100025c9      call  dword [sym.imp.KERNEL32.dll_lstrlenW] ; 0x10005020 ; int lstrlenW(LPCWSTR lpString)
│           0x100025cf      sub   eax, 0x01
│       ┌─< 0x100025d2      js    0x100025ec
│       │   0x100025d4      mov   ecx, 0x5c                            ; '\' ; 92
│       │   0x100025d9      lea   esp, dword [esp]
│      ┌──> 0x100025e0      cmp   word [var_22ch + 0x4], cx
│     ┌───< 0x100025e5      jz    0x100025ec
│     │╎│   0x100025e7      sub   eax, 0x01
│     │└──< 0x100025ea      jns   0x100025e0
│     └─└─> 0x100025ec      mov   ebx, dword [sym.imp.KERNEL32.dll_lstrcatW] ; [0x10005064:4]=0x5a20 ; " Z"
│           0x100025f2      mov   ebp, dword [sym.imp.KERNEL32.dll_Sleep] ; [0x10005094:4]=0x59ba
│           0x100025f8      inc   eax
│           0x100025f9      xor   ecx, ecx
│           0x100025fb      lea   edi, dword [var_22ch + 0x4]
│           0x100025ff      xor   esi, esi
│           0x10002601      mov   word [edi], cx
│           0x10002604      mov   dword [var_218h], esi
│       ┌─< 0x10002608      jmp   0x10002614
..
│      ┌──> 0x10002610      mov   esi, dword [var_234h]
│      ╎│   ; CODE XREF from fcn.100025b0 @ 0x10002608
│      ╎└─> 0x10002614      push  data.10005428                        ; 0x10005428 ; LPCWSTR lpString2
│      ╎    0x10002619      push  edi                                  ; LPWSTR lpString1
│      ╎    0x1000261a      call  dword [sym.imp.KERNEL32.dll_lstrcpyW] ; 0x10005030 ; "\"X" ; LPWSTR lstrcpyW(LPWSTR lpString1, LPCWSTR lpString2)
│      ╎    0x10002620      test  esi, esi
```

### `fcn.1000167d` (`0x1000167d`)
- **Matched Sinks:** `None`
- **Matched Strings:** `.LNK`
```asm
            ; DATA XREF from fcn.10001430 @ 0x1000144f
            ; CALL XREF from data.10001580 @ +0x45
            ; CALL XREF from data.10001700 @ +0x59
┌ fcn.10001600(int32_t arg_4h, int32_t arg_8h);
│           ; var int32_t var_1ch @ stack - 0x1c
│           ; var int32_t var_18h @ stack - 0x18
│           ; var int32_t var_14h @ stack - 0x14
│           ; var int32_t var_10h @ stack - 0x10
│           ; var int32_t var_4h @ stack - 0x4
│           ; arg int32_t arg_4h @ stack + 0x4
│           ; arg int32_t arg_8h @ stack + 0x8
│           0x10001600      push  ebp
│           0x10001601      mov   ebp, esp
│           0x10001603      and   esp, 0xfffffff8
│           0x10001606      sub   esp, 0x0c
│           0x10001609      cmp   dword [data.10006180], 0x00          ; [0x10006180:4]=0
│           0x10001610      push  ebx
│           0x10001611      push  esi
│           0x10001612      push  edi
│       ┌─< 0x10001613      jnz   0x10001620
│      ┌──> 0x10001615      xor   eax, eax
│      ╎│   0x10001617      pop   edi
│      ╎│   0x10001618      pop   esi
│      ╎│   0x10001619      pop   ebx
│      ╎│   0x1000161a      mov   esp, ebp
│      ╎│   0x1000161c      pop   ebp
│      ╎│   0x1000161d      ret   0x08
│      ╎└─> 0x10001620      mov   esi, dword [arg_8h]
│      ╎    ; CODE XREF from fcn.10001600 @ 0x100016c9
│     ┌─┌─> 0x10001623      mov   eax, dword [arg_4h]
│     ╎╎╎   0x10001626      push  esi
│     ╎╎╎   0x10001627      push  eax
│     ╎╎╎   0x10001628      call  dword [data.10006180]                ; 0x10006180
│     ╎╎╎   0x1000162e      test  eax, eax
│     ╎└──< 0x10001630      jz    0x10001615
│     ╎ ╎   0x10001632      mov   ecx, dword [esi+0x20]
│     ╎ ╎   0x10001635      mov   edx, dword [esi+0x1c]
│     ╎ ╎   0x10001638      lea   ebx, dword [esi+0x2c]
│     ╎ ╎   0x1000163b      push  ebx                                  ; LPCWSTR lpString
│     ╎ ╎   0x1000163c      mov   dword [var_14h], ecx
│     ╎ ╎   0x10001640      mov   dword [var_10h], edx
│     ╎ ╎   0x10001644      call  dword [sym.imp.KERNEL32.dll_lstrlenW] ; 0x10005020 ; int lstrlenW(LPCWSTR lpString)
│     ╎ ╎   0x1000164a      add   eax, eax
│     ╎ ╎   0x1000164c      test  al, 0x01                             ; 1
│     ╎┌──< 0x1000164e      jnz   0x100016e9
│     ╎│╎   0x10001654      mov   ecx, dword [var_4h]
│     ╎│╎   0x10001658      cdq
│     ╎│╎   0x10001659      sub   eax, edx
│     ╎│╎   0x1000165b      mov   edi, eax
│     ╎│╎   0x1000165d      mov   eax, dword [var_14h]
```

## 6. Defanged Indicators of Compromise (IOCs)

| Type | Value |
| :--- | :--- |
| SHA-256 | `0e21f85809123aacf5fb0cf20e628cb02b14d2536298237f98a501d5fd16b373` |
| SHA-1 | `fed3575c7840f916f11197d9df11f6822041c74d` |
| MD5 | `22154b113327f1c3a399d4cb19610a6f` |
| Imphash | `be2c3036d981fa5ac54d71ba4ce15c7d` |
| NTDLL_SYS | `NTDLL.DLL` (`0x10005370`) |
| LNK_SPREAD | `.LNK` (`0x10005384`) |
| NTDLL_SYS | `KERNEL32.DLL` (`0x100053b8`) |
| LNK_SPREAD | `Copy of Shortcut to.lnk` (`0x1000558c`) |
| NTDLL_SYS | `KERNEL32.dll` (`0x10005a44`) |
