# Memory Forensics Investigation

## 1. Investigation Overview

This project involved analyzing a Windows memory image using the Volatility 3 framework. The objective was to investigate running processes, examine memory structures, and identify potential indicators of malicious activity.

**Evidence File:** `cridex.vmem`  
**Operating System:** Windows XP SP3 (32-bit)  
**Analysis Framework:** Volatility 3  
**Framework Version:** 2.28.2  
**Primary Focus:** Process analysis and suspicious memory regions

The memory image was obtained from a public digital forensics training dataset. It was treated as potentially malicious evidence throughout the investigation.

## 2. Investigation Objectives

- Identify running processes and their parent-child relationships.
- Examine process command-line information.
- Review loaded DLLs and modules.
- Identify suspicious memory regions.
- Cross-reference findings using multiple Volatility plugins.
- Document findings and explain their forensic significance.

## 3. Tools and Commands Used

The following Volatility 3 plugins were used:

| Plugin | Purpose |
|---|---|
| `windows.info` | Identify operating system and memory information |
| `windows.pslist` | List active processes |
| `windows.pstree` | Examine parent-child process relationships |
| `windows.psscan` | Scan memory for process structures |
| `windows.cmdline` | Examine process command-line arguments |
| `windows.dlllist` | List loaded DLLs |
| `windows.malfind` | Identify potentially injected or suspicious memory regions |
| `windows.vadinfo` | Examine virtual memory regions |
| `windows.ldrmodules` | Compare memory modules against Windows loader lists |
| `windows.dumpfiles` | Extract cached file objects |

## 4. Process Investigation

The `windows.pslist` and `windows.pstree` plugins were used to identify processes and examine their relationships.

Several normal Windows system processes were identified, including:

- `System`
- `smss.exe`
- `csrss.exe`
- `winlogon.exe`
- `services.exe`
- `lsass.exe`
- `svchost.exe`
- `spoolsv.exe`
- `explorer.exe`

One process of particular interest was:

**Process:** `reader_sl.exe`  
**PID:** 1640  
**Parent PID:** 1484  
**Parent Process:** `explorer.exe`  
**Reported Path:** `C:\Program Files\Adobe\Reader 9.0\Reader\reader_sl.exe`

Although the reported path resembles a legitimate Adobe Reader installation, a file path alone cannot establish that an executable is authentic or trustworthy.

The parent process relationship and reported executable path were recorded for further investigation.

## 5. Suspicious Memory Analysis

### 5.1 Malfind Results

The `windows.malfind` plugin identified potentially suspicious memory regions in several processes, including:

- PID 584: `csrss.exe`
- PID 608: `winlogon.exe`
- PID 1484: `explorer.exe`
- PID 1640: `reader_sl.exe`

The region associated with `reader_sl.exe` was selected for further examination.

**Memory Region:** `0x3d0000 – 0x3f0fff`

**Memory Protection:** `PAGE_EXECUTE_READWRITE`

The memory region contained an `MZ` header, which is commonly associated with Windows executable files.

Executable, writable memory containing an executable header is noteworthy because it can be associated with manually mapped code or process injection.

However, these characteristics alone do not prove malicious activity.

### 5.2 VAD Information

The `windows.vadinfo` plugin was used to examine the suspicious memory region.

It independently identified the same address range:

`0x3d0000 – 0x3f0fff`

The reported memory protection was:

`PAGE_EXECUTE_READWRITE`

This supported the initial observation made by `malfind`.

### 5.3 Loaded Module Investigation

The `windows.ldrmodules` plugin was used to examine whether the suspicious region appeared in the normal Windows loader module lists.

The following results were observed:

| Field | Result |
|---|---|
| Process | reader_sl.exe |
| PID | 1640 |
| Base Address | 0x3d0000 |
| InLoad | False |
| InInit | False |
| InMem | False |

The three `False` values indicate that the region was not found in the corresponding loader lists.

This is significant because executable memory that is not registered in the normal loader lists can be an indicator of manually mapped or injected code.

Combined with the `malfind` and `vadinfo` findings, this increased suspicion surrounding the memory region.

## 6. Additional Investigation

The `windows.dumpfiles` plugin was executed against PID 1640.

Volatility extracted 24 file objects:

- 5 `.dat` files
- 19 `.img` files

None of the extracted filenames explicitly identified themselves as `reader_sl.exe`.

The extracted objects were not treated as proof of malicious activity. The plugin examines cached file objects and does not necessarily extract the suspicious VAD region itself.

The `windows.netscan` plugin was also attempted. However, it was unsuccessful because the plugin did not support the Windows XP version identified in the memory image.

As a result, network connection analysis could not be completed.

## 7. Key Findings

The investigation produced several findings worth documenting:

1. The process `reader_sl.exe` was identified with PID 1640.
2. Its reported executable path resembled an Adobe Reader installation.
3. `malfind` identified a suspicious memory region containing an `MZ` header.
4. The region had `PAGE_EXECUTE_READWRITE` memory permissions.
5. `vadinfo` independently identified the same memory region.
6. `ldrmodules` reported that the region was absent from all three examined Windows loader lists.

The combination of these findings suggests potentially injected or manually mapped executable code within the `reader_sl.exe` process.

Further analysis would be required to establish the exact nature and origin of the code.

## 8. Limitations

Several limitations affected the investigation:

- The memory image represented an older Windows XP environment.
- The `windows.netscan` plugin could not successfully analyze this operating system version.
- The suspicious memory region was identified but not successfully extracted for independent code analysis.
- The reported executable path could not independently establish file authenticity.
- Memory analysis alone does not establish the identity or intent of whoever introduced suspicious code.

These limitations were considered when interpreting the findings.

## 9. Conclusion

The memory investigation identified suspicious executable memory associated with the `reader_sl.exe` process.

The most significant finding was a memory region at `0x3d0000` that had executable and writable permissions, contained an executable header, and was absent from the three examined Windows loader lists.

These characteristics are consistent with possible process injection or manually mapped executable code.

Although the investigation did not establish the exact origin or behavior of the code, cross-referencing results from `malfind`, `vadinfo`, and `ldrmodules` demonstrated how multiple forensic techniques can be used together to identify suspicious activity in a memory image.

## 10. Skills Demonstrated

- Windows memory forensics
- Volatility 3 framework
- Process enumeration and analysis
- Parent-child process investigation
- DLL and module analysis
- Virtual Address Descriptor (VAD) analysis
- Suspicious memory identification
- Memory injection indicators
- Evidence interpretation
- Technical documentation and forensic reporting
