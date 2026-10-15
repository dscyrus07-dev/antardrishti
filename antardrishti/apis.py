"""Group imported APIs into feature areas so a reader can see what a program does."""

from __future__ import annotations

import re
from collections import defaultdict
from typing import Any

from .binary import Binary

# (area, regex over the bare import name). First match wins.
_AREAS: list[tuple[str, re.Pattern[str]]] = [
    ("crypto", re.compile(r"^(Crypt|BCrypt|NCrypt|CertOpen|CertFind|CertGet|PFX|EVP_|AES_|SHA\d|MD5_|RSA_|EC_KEY|RAND_bytes|SSL_|TLS_|CC_SHA|CC_MD5|CCCrypt|SecKey|SecItem|gnutls_|mbedtls_)", re.I)),
    ("network", re.compile(r"^(WSA|socket$|connect$|bind$|listen$|accept$|send$|sendto$|recv$|recvfrom$|select$|getaddrinfo|gethostbyname|inet_|htons|ntohs|htonl|ntohl|closesocket|shutdown$|Internet|HttpOpen|HttpSend|HttpQuery|WinHttp|URLDownload|curl_|CFNetwork|CFHTTP|NSURL|WebSocket|DnsQuery|getnameinfo|ioctlsocket)", re.I)),
    ("registry", re.compile(r"^(Reg[A-Z]|SHGetValue|SHSetValue|SHRegGet)")),
    ("file", re.compile(r"^(CreateFile|ReadFile|WriteFile|DeleteFile|CopyFile|MoveFile|FindFirstFile|FindNextFile|GetFileAttributes|SetFileAttributes|GetFileSize|SetFilePointer|FlushFileBuffers|CreateDirectory|RemoveDirectory|GetTempPath|GetTempFileName|fopen|fclose|fread|fwrite|fseek|ftell|fgets|fputs|fprintf|open$|open64|close$|read$|write$|lseek|stat$|fstat|lstat|unlink|rename$|mkdir|rmdir|opendir|readdir|_wfopen|_open|_read|_write|NtCreateFile|NtReadFile|NtWriteFile|ZwCreateFile|GetFullPathName|PathFile|SHFileOperation|GetFinalPathName|ReplaceFile|LockFile|UnlockFile|MapViewOfFile|CreateFileMapping|UnmapViewOfFile)", re.I)),
    ("process_thread", re.compile(r"^(CreateProcess|OpenProcess|TerminateProcess|ExitProcess|GetExitCodeProcess|CreateThread|CreateRemoteThread|ExitThread|OpenThread|SuspendThread|ResumeThread|GetCurrentProcess|GetCurrentThread|WaitForSingleObject|WaitForMultipleObjects|ShellExecute|WinExec|system$|popen|fork$|execv|execl|execve|posix_spawn|pthread_|_beginthread|CreateToolhelp32Snapshot|Process32|Thread32|Module32|EnumProcesses|NtQueryInformationProcess|GetProcessId|SetThreadContext|GetThreadContext|QueueUserAPC|TlsAlloc|TlsGetValue|TlsSetValue|Fls)", re.I)),
    ("memory", re.compile(r"^(VirtualAlloc|VirtualFree|VirtualProtect|VirtualQuery|HeapAlloc|HeapFree|HeapReAlloc|HeapCreate|GetProcessHeap|LocalAlloc|LocalFree|GlobalAlloc|GlobalFree|malloc$|calloc$|realloc$|free$|mmap|munmap|mprotect|ReadProcessMemory|WriteProcessMemory|RtlMoveMemory|RtlCopyMemory|memcpy$|memmove$|memset$|_aligned_malloc|operator new|_Znwm|_Znam|_ZdlPv)", re.I)),
    ("dynamic_loading", re.compile(r"^(LoadLibrary|GetProcAddress|FreeLibrary|GetModuleHandle|LdrLoadDll|LdrGetProcedureAddress|dlopen|dlsym|dlclose|NSLinkModule|NSAddImage)", re.I)),
    ("ui", re.compile(r"^(CreateWindow|DestroyWindow|ShowWindow|UpdateWindow|MessageBox|DialogBox|CreateDialog|SendMessage|PostMessage|GetMessage|PeekMessage|DispatchMessage|TranslateMessage|DefWindowProc|RegisterClass|LoadIcon|LoadCursor|LoadMenu|SetWindowText|GetWindowText|GetDC|ReleaseDC|BeginPaint|EndPaint|InvalidateRect|SetMenu|TrackPopupMenu|GetOpenFileName|GetSaveFileName|ChooseFont|ChooseColor|Gdi|BitBlt|CreateFont|SelectObject|DeleteObject|TextOut|DrawText|SetTextColor|SetBkColor|gtk_|g_signal|Qt|NSApp|NSWindow|UIApplication|XOpenDisplay|XCreateWindow)", re.I)),
    ("input_capture", re.compile(r"^(GetAsyncKeyState|GetKeyState|GetKeyboardState|SetWindowsHookEx|UnhookWindowsHookEx|CallNextHookEx|RegisterRawInputDevices|GetRawInputData|GetCursorPos|SetCursorPos|BlockInput|keybd_event|mouse_event|SendInput|AttachThreadInput)")),
    ("clipboard", re.compile(r"^(OpenClipboard|CloseClipboard|GetClipboardData|SetClipboardData|EmptyClipboard|EnumClipboardFormats|RegisterClipboardFormat|IsClipboardFormatAvailable|AddClipboardFormatListener)")),
    ("screen_capture", re.compile(r"^(BitBlt|StretchBlt|PrintWindow|GetDIBits|CreateCompatibleBitmap|CGWindowListCreateImage|CGDisplayCreateImage|XGetImage)")),
    ("services", re.compile(r"^(OpenSCManager|CreateService|OpenService|StartService|ControlService|DeleteService|ChangeServiceConfig|QueryServiceStatus|StartServiceCtrlDispatcher|RegisterServiceCtrlHandler|SetServiceStatus)")),
    ("security_tokens", re.compile(r"^(OpenProcessToken|OpenThreadToken|AdjustTokenPrivileges|LookupPrivilegeValue|GetTokenInformation|ImpersonateLoggedOnUser|DuplicateToken|LogonUser|CreateProcessAsUser|CreateProcessWithToken|SetSecurityInfo|GetSecurityInfo|InitializeSecurityDescriptor|SetSecurityDescriptorDacl|ConvertStringSecurityDescriptor|CheckTokenMembership|AllocateAndInitializeSid|setuid|setgid|seteuid|getuid|geteuid)")),
    ("com_ole", re.compile(r"^(CoCreateInstance|CoInitialize|CoUninitialize|CoTaskMem|OleInitialize|SysAllocString|SysFreeString|VariantInit|VariantClear|CLSIDFromString|IIDFromString|CoGetObject|CoCreateGuid)")),
    ("diagnostics_debug", re.compile(r"^(IsDebuggerPresent|CheckRemoteDebuggerPresent|OutputDebugString|DebugBreak|NtQueryInformationProcess|NtSetInformationThread|ptrace|MiniDumpWriteDump|SymInitialize|StackWalk|RtlCaptureStackBackTrace|RtlCaptureContext|RtlLookupFunctionEntry|RtlVirtualUnwind|UnhandledExceptionFilter|SetUnhandledExceptionFilter|RaiseException|AddVectoredExceptionHandler)")),
    ("time", re.compile(r"^(GetTickCount|GetSystemTime|GetLocalTime|QueryPerformanceCounter|QueryPerformanceFrequency|Sleep$|SleepEx|time$|clock$|gettimeofday|clock_gettime|nanosleep|usleep|localtime|gmtime|strftime|mktime|SetTimer|KillTimer|timeSetEvent|CreateWaitableTimer|GetSystemTimeAsFileTime|FileTimeToSystemTime)", re.I)),
    ("synchronization", re.compile(r"^(EnterCriticalSection|LeaveCriticalSection|InitializeCriticalSection|DeleteCriticalSection|CreateMutex|OpenMutex|ReleaseMutex|CreateEvent|OpenEvent|SetEvent|ResetEvent|CreateSemaphore|ReleaseSemaphore|AcquireSRWLock|ReleaseSRWLock|InitializeSRWLock|Interlocked|WakeConditionVariable|SleepConditionVariable|InitOnceExecuteOnce|pthread_mutex|pthread_cond|sem_)")),
    ("system_info", re.compile(r"^(GetSystemInfo|GetNativeSystemInfo|GetVersion|RtlGetVersion|GetComputerName|GetUserName|GetEnvironmentVariable|SetEnvironmentVariable|ExpandEnvironmentStrings|GetSystemDirectory|GetWindowsDirectory|GetSystemMetrics|GetLogicalDrives|GetDriveType|GetDiskFreeSpace|GetVolumeInformation|GlobalMemoryStatus|uname|sysctl|getenv$|gethostname|GetUserDefaultLocaleName|GetLocaleInfo|GetUserDefaultLCID)", re.I)),
    ("string_locale", re.compile(r"^(MultiByteToWideChar|WideCharToMultiByte|lstr|CharUpper|CharLower|CompareString|LCMapString|strlen$|wcslen$|strcmp|strncmp|strcpy|strncpy|strcat|sprintf|snprintf|swprintf|vsnprintf|printf$|wprintf|puts$|sscanf|strtol|strtoul|atoi|atof|strstr|strchr|strrchr|tolower|toupper|_stricmp|_wcsicmp|iswalpha|isalpha|isdigit|isspace)", re.I)),
    ("runtime_crt", re.compile(r"^(_initterm|_initterm_e|__p___argc|__p___argv|__p___wargv|_get_initial|_set_app_type|_configure|_register_thread_local|_crt_atexit|_cexit|_c_exit|_exit$|exit$|abort$|atexit|_onexit|__getmainargs|__set_app_type|__setusermatherr|_controlfp|_seh_filter|__C_specific_handler|__CxxFrameHandler|_CxxThrowException|__std_|_invalid_parameter|__acrt|__vcrt|__security_|__report_gsfailure|__libc_start_main|__cxa_|_Unwind|__gxx_personality|__stack_chk_fail|_purecall|terminate$|__dllonexit|_amsg_exit|_errno|__errno_location|__imp_)", re.I)),
]

AREA_DESCRIPTIONS = {
    "crypto": "Cryptography and certificates",
    "network": "Network communication",
    "registry": "Windows registry access",
    "file": "File system access",
    "process_thread": "Processes and threads",
    "memory": "Memory management",
    "dynamic_loading": "Runtime library loading / symbol resolution",
    "ui": "User interface and graphics",
    "input_capture": "Keyboard/mouse input and hooks",
    "clipboard": "Clipboard access",
    "screen_capture": "Screen or window image capture",
    "services": "Service control",
    "security_tokens": "Tokens, privileges and access control",
    "com_ole": "COM / OLE",
    "diagnostics_debug": "Debugging, crash handling and diagnostics",
    "time": "Time and timers",
    "synchronization": "Synchronization primitives",
    "system_info": "System and environment information",
    "string_locale": "Strings, text conversion and formatting",
    "runtime_crt": "Language runtime / CRT plumbing",
}


def _bare(name: str) -> str:
    name = name.lstrip("_") if name.startswith("__imp_") else name
    if name.startswith("_") and not name.startswith("__"):
        name = name[1:]
    return re.sub(r"@\d+$", "", name)


def area_of(name: str) -> str | None:
    bare = _bare(name)
    for area, rx in _AREAS:
        if rx.search(bare):
            return area
    return None


def categorize(binary: Binary) -> dict[str, Any]:
    areas: dict[str, list[str]] = defaultdict(list)
    other: list[str] = []
    for imp in binary.imports:
        area = area_of(imp.name)
        label = f"{imp.library}!{imp.name}" if imp.library else imp.name
        if area:
            areas[area].append(label)
        else:
            other.append(label)
    ordered = sorted(areas.items(), key=lambda kv: (-len(kv[1]), kv[0]))
    return {
        "areas": [{"area": a, "description": AREA_DESCRIPTIONS.get(a, a), "count": len(v), "apis": sorted(set(v))} for a, v in ordered],
        "uncategorized": len(other),
        "libraries": sorted({i.library for i in binary.imports if i.library}),
    }
