#!/usr/bin/env python3
"""
Advanced Malware Scanner v4.1
Enhanced features:
- File signature detection (magic bytes)
- Rich header parsing
- Code signature verification
- Advanced string analysis (Base64, XOR, crypto addresses, C2)
- Control flow analysis (anti-disassembly, shellcode, code caves)
- VirusTotal API integration for family identification
"""

import os
import sys
import math
import re
import mmap
import hashlib
import struct
import base64
import requests
from datetime import datetime, timezone
from collections import Counter, defaultdict
from typing import Dict, List, Set, Optional, Any, Tuple

try:
    import pefile
except ImportError:
    print("[!] Error: 'pefile' missing. Install via: pip install pefile")
    sys.exit(1)

try:
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_MODE_64
    HAS_CAPSTONE = True
except ImportError:
    HAS_CAPSTONE = False

try:
    import yara
    HAS_YARA = True
except ImportError:
    HAS_YARA = False


# ============================================================================
# FILE SIGNATURES (Magic Bytes)
# ============================================================================

FILE_SIGNATURES = {
    b'MZ': ('PE Executable', 'executable'),
    b'\x7fELF': ('ELF Binary', 'executable'),
    b'PK\x03\x04': ('ZIP Archive', 'archive'),
    b'PK\x05\x06': ('ZIP Archive (empty)', 'archive'),
    b'Rar!\x1a\x07\x00': ('RAR Archive v4', 'archive'),
    b'Rar!\x1a\x07\x01\x00': ('RAR Archive v5', 'archive'),
    b'\x1f\x8b': ('GZIP Compressed', 'archive'),
    b'\x1f\x9d': ('LZW Compressed', 'archive'),
    b'\x1f\xa0': ('LZH Compressed', 'archive'),
    b'BZh': ('BZIP2 Compressed', 'archive'),
    b'\xfd7zXZ\x00': ('XZ Compressed', 'archive'),
    b'7z\xbc\xaf\x27\x1c': ('7-Zip Archive', 'archive'),
    b'%PDF': ('PDF Document', 'document'),
    b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1': ('OLE/Office Document', 'document'),
    b'PK\x03\x04\x14\x00\x06\x00': ('Office Open XML', 'document'),
    b'{\\rtf': ('RTF Document', 'document'),
    b'SQLite format 3': ('SQLite Database', 'database'),
    b'\x00\x00\x00\x1c\x66\x74\x79\x70': ('MP4 Video', 'media'),
    b'\x00\x00\x00\x20\x66\x74\x79\x70': ('MP4 Video', 'media'),
    b'GIF87a': ('GIF Image', 'media'),
    b'GIF89a': ('GIF Image', 'media'),
    b'\x89PNG\r\n\x1a\n': ('PNG Image', 'media'),
    b'\xff\xd8\xff': ('JPEG Image', 'media'),
    b'BM': ('BMP Image', 'media'),
    b'II*\x00': ('TIFF Image (LE)', 'media'),
    b'MM\x00*': ('TIFF Image (BE)', 'media'),
    b'RIFF': ('RIFF Container (AVI/WAV)', 'media'),
    b'\xca\xfe\xba\xbe': ('Java Class/Mach-O Fat', 'executable'),
    b'\xfe\xed\xfa\xce': ('Mach-O 32-bit', 'executable'),
    b'\xfe\xed\xfa\xcf': ('Mach-O 64-bit', 'executable'),
    b'\xcf\xfa\xed\xfe': ('Mach-O 64-bit (LE)', 'executable'),
    b'dex\n': ('Android DEX', 'executable'),
    b'\x50\x4b\x03\x04': ('APK/JAR Archive', 'archive'),
    b'#!': ('Shell Script', 'script'),
    b'<?php': ('PHP Script', 'script'),
    b'<?xml': ('XML Document', 'document'),
    b'<html': ('HTML Document', 'document'),
    b'<!DOCTYPE': ('HTML Document', 'document'),
    b'\xef\xbb\xbf': ('UTF-8 BOM Text', 'text'),
    b'\xff\xfe': ('UTF-16 LE BOM', 'text'),
    b'\xfe\xff': ('UTF-16 BE BOM', 'text'),
}

# Rich header product IDs (compiler identification)
RICH_PRODUCT_IDS = {
    0x0001: 'Import0 (VS6 import files)',
    0x0002: 'Linker510',
    0x0003: 'Cvtomf510',
    0x0004: 'Linker600',
    0x0005: 'Cvtomf600',
    0x0006: 'Cvtres500',
    0x0007: 'Utc11_Basic',
    0x0008: 'Utc11_C',
    0x0009: 'Utc11_CPP',
    0x000a: 'Aliasobj60',
    0x000b: 'Cvtpgd1300',
    0x000c: 'Cvtpgd1310',
    0x000d: 'Utc12_Basic',
    0x000e: 'Utc12_C',
    0x000f: 'Utc12_CPP',
    0x0010: 'Utc12_LTCG_C',
    0x0011: 'Utc12_LTCG_CPP',
    0x0012: 'Utc12_LTCG_MSIL',
    0x0013: 'Linker624',
    0x0014: 'Cvtomf624',
    0x0015: 'Linker710',
    0x0016: 'Cvtomf710',
    0x0017: 'Linker800',
    0x0018: 'Cvtomf800',
    0x0019: 'Utc13_Basic',
    0x001a: 'Utc13_C',
    0x001b: 'Utc13_CPP',
    0x001c: 'Utc13_LTCG_C',
    0x001d: 'Utc13_LTCG_CPP',
    0x001e: 'Linker900',
    0x001f: 'Masm710',
    0x0020: 'Masm800',
    0x0021: 'Masm900',
    0x0022: 'Masm1000',
    0x0023: 'Masm1010',
    0x0024: 'Masm1100',
    0x0025: 'Masm1200',
    0x0026: 'Masm1210',
    0x0027: 'Masm1400',
    0x0040: 'Utc1310_C',
    0x0041: 'Utc1310_CPP',
    0x0042: 'Utc1310_LTCG_C',
    0x0043: 'Utc1310_LTCG_CPP',
    0x0044: 'Linker1010',
    0x0045: 'Utc1400_C',
    0x0046: 'Utc1400_CPP',
    0x0047: 'Utc1400_LTCG_C',
    0x0048: 'Utc1400_LTCG_CPP',
    0x0049: 'Linker1100',
    0x004a: 'Utc1500_C',
    0x004b: 'Utc1500_CPP',
    0x004c: 'Utc1500_LTCG_C',
    0x004d: 'Utc1500_LTCG_CPP',
    0x004e: 'Linker1200',
    0x004f: 'Utc1600_C',
    0x0050: 'Utc1600_CPP',
    0x0051: 'Utc1600_LTCG_C',
    0x0052: 'Utc1600_LTCG_CPP',
    0x0053: 'Linker1210',
    0x0054: 'Utc1610_C',
    0x0055: 'Utc1610_CPP',
    0x0056: 'Utc1610_LTCG_C',
    0x0057: 'Utc1610_LTCG_CPP',
    0x0058: 'Linker1400',
    0x0059: 'Utc1700_C',
    0x005a: 'Utc1700_CPP',
    0x005b: 'Utc1700_LTCG_C',
    0x005c: 'Utc1700_LTCG_CPP',
    0x005d: 'Linker1410',
    0x005e: 'Utc1710_C',
    0x005f: 'Utc1710_CPP',
    0x0060: 'Utc1710_LTCG_C',
    0x0061: 'Utc1710_LTCG_CPP',
    0x0062: 'Linker1420',
    0x0063: 'Utc1720_C',
    0x0064: 'Utc1720_CPP',
    0x0065: 'Utc1720_LTCG_C',
    0x0066: 'Utc1720_LTCG_CPP',
}

# Shellcode patterns
SHELLCODE_PATTERNS = {
    'PEB Access (fs:[30])': rb'\x64[\xa1\x8b][\x00\x30]',
    'PEB Access (gs:[60])': rb'\x65[\xa1\x8b][\x00\x60]',
    'Kernel32 Walking': rb'\x8b[\x40\x48\x50\x58]\x0c\x8b[\x40\x48\x50\x58]\x14',
'API Hashing (ROR13)': rb'\xc1[\xc0-\xcf]\x0d',
'API Hashing (ROR7)': rb'\xc1[\xc0-\xcf]\x07',
    'GetPC (call/pop)': rb'\xe8\x00\x00\x00\x00[\x58-\x5f]',
    'GetPC (fstenv)': rb'\xd9\xee\xd9\x74\x24\xf4',
    'GetPC (fnstenv)': rb'\xd9\xd0\xd9\x74\x24\xf4',
    'WoW64 Syscall': rb'\x64\xff\x15\xc0\x00\x00\x00',
    'Int 2E Syscall': rb'\xcd\x2e',
    'Syscall Instruction': rb'\x0f\x05',
    'Sysenter': rb'\x0f\x34',
    'Heaven\'s Gate (x64)': rb'\xea[\x00-\xff]{4}\x33\x00',
    'NOP Sled': rb'\x90{10,}',
    'XOR Decoder Loop': rb'\x31[\xc0-\xff]\x31[\xc0-\xff][\x80\x30\x31]',
}

# Anti-disassembly patterns
ANTI_DISASM_PATTERNS = {
    'Push/Ret Obfuscation': rb'\x68[\x00-\xff]{4}\xc3',
    'Opaque Predicate (jz/jnz)': rb'\x74.\x75.',
    'Jump into Instruction': rb'\xeb\xff',
    'Call $+5 Trick': rb'\xe8\x00\x00\x00\x00',
    'Fake Conditional': rb'\x74\x03\x75\x01',
    'SEH Abuse': rb'\x64\xa1\x00\x00\x00\x00',
    'int3_breakpoint': rb'\xcc',
    'Garbage Bytes': rb'\x0f\x0b',
}

# C2 command patterns
C2_PATTERNS = {
    'HTTP Beacon': [
        r'GET\s+/[a-zA-Z0-9/_-]+\s+HTTP',
        r'POST\s+/[a-zA-Z0-9/_-]+\s+HTTP',
        r'User-Agent:\s*Mozilla',
    ],
    'DNS Tunneling': [
        r'[a-zA-Z0-9]{20,}\.(com|net|org|info)',
        r'TXT\s+record',
    ],
    'IRC C2': [
        r'PRIVMSG\s+#',
        r'JOIN\s+#',
        r'NICK\s+',
        r'USER\s+.*\s+.*\s+.*\s+:',
    ],
    'Cobalt Strike': [
        r'/submit\.php\?id=',
        r'__cfduid=',
        r'/pixel\.gif',
        r'/ca\?',
        r'/push\?',
    ],
    'Metasploit': [
        r'4d5a9000',
        r'meterpreter',
        r'reverse_tcp',
        r'reverse_https',
    ],
}

# Cryptocurrency wallet patterns
CRYPTO_PATTERNS = {
    'Ethereum': r'\b0x[a-fA-F0-9]{40}\b',
    'Monero': r'\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b',
    'Bitcoin (P2PKH)': r'\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b',
    'Bitcoin (Bech32)': r'\bbc1[a-zA-HJ-NP-Z0-9]{39,59}\b',
    'Litecoin': r'\b[LM3][a-km-zA-HJ-NP-Z1-9]{26,33}\b',
    'Dogecoin': r'\bD[5-9A-HJ-NP-U][1-9A-HJ-NP-Za-km-z]{32}\b',
    'Dash': r'\bX[1-9A-HJ-NP-Za-km-z]{33}\b',
    'Ripple': r'\br[0-9a-zA-Z]{24,34}\b',
    'Bitcoin Cash': r'\b(bitcoincash:)?[qp][a-z0-9]{41}\b',
    'Zcash': r'\bt1[a-zA-Z0-9]{33}\b',
}


# ============================================================================
# VIRUSTOTAL FAMILY DETECTION
# ============================================================================

class VirusTotalClient:
    """VirusTotal API client for malware family identification"""

    def __init__(self, api_key: Optional[str] = None):
        self.api_key = api_key or os.environ.get('VT_API_KEY')
        self.base_url = "https://www.virustotal.com/api/v3"

    def get_family_info(self, file_hash: str) -> Dict[str, Any]:
        """Query VT for malware family information only"""
        if not self.api_key:
            return {'error': 'No API key provided', 'found': False}

        try:
            headers = {"x-apikey": self.api_key}
            resp = requests.get(
                f"{self.base_url}/files/{file_hash}",
                headers=headers,
                timeout=30
            )

            if resp.status_code == 200:
                attr = resp.json()['data']['attributes']
                stats = attr.get('last_analysis_stats', {})
                threat_class = attr.get('popular_threat_classification', {})

                return {
                    'found': True,
                    'detection_ratio': f"{stats.get('malicious', 0)}/{sum(stats.values())}",
                    'family': threat_class.get('suggested_threat_label'),
                    'family_type': threat_class.get('popular_threat_category', []),
                    'family_names': threat_class.get('popular_threat_name', []),
                    'tags': attr.get('tags', []),
                    'type_tags': attr.get('type_tags', []),
                    'names': attr.get('names', [])[:5],
                    'sandbox_verdicts': self._parse_sandbox_verdicts(attr.get('sandbox_verdicts', {})),
                    'crowdsourced_ids': self._parse_crowdsourced(attr.get('crowdsourced_ids_results', [])),
                }
            elif resp.status_code == 404:
                return {'found': False, 'error': 'Sample not found in VT database'}
            elif resp.status_code == 401:
                return {'found': False, 'error': 'Invalid API key'}
            elif resp.status_code == 429:
                return {'found': False, 'error': 'API rate limit exceeded'}
            else:
                return {'found': False, 'error': f'HTTP {resp.status_code}'}

        except requests.exceptions.Timeout:
            return {'found': False, 'error': 'Request timeout'}
        except requests.exceptions.RequestException as e:
            return {'found': False, 'error': str(e)}

    def _parse_sandbox_verdicts(self, verdicts: dict) -> List[Dict]:
        results = []
        for sandbox, data in verdicts.items():
            if data.get('malware_classification'):
                results.append({
                    'sandbox': sandbox,
                    'family': data.get('malware_classification', []),
                    'category': data.get('category'),
                })
        return results

    def _parse_crowdsourced(self, ids_results: list) -> List[Dict]:
        families = []
        for result in ids_results[:10]:
            if result.get('rule_category') == 'malware':
                families.append({
                    'rule': result.get('rule_msg', ''),
                    'source': result.get('rule_source', ''),
                })
        return families


# ============================================================================
# THREAT INTELLIGENCE DATABASE (Local Static Analysis)
# ============================================================================

SUSPICIOUS_APIS = {
    'VirtualAlloc': {'score': 30, 'category': 'Memory', 'risk': 'high'},
    'VirtualAllocEx': {'score': 42, 'category': 'Memory', 'risk': 'critical'},
    'VirtualProtect': {'score': 35, 'category': 'Memory', 'risk': 'high'},
    'VirtualProtectEx': {'score': 40, 'category': 'Memory', 'risk': 'critical'},
    'WriteProcessMemory': {'score': 48, 'category': 'Injection', 'risk': 'critical'},
    'ReadProcessMemory': {'score': 28, 'category': 'Injection', 'risk': 'high'},
    'CreateRemoteThread': {'score': 50, 'category': 'Injection', 'risk': 'critical'},
    'CreateRemoteThreadEx': {'score': 52, 'category': 'Injection', 'risk': 'critical'},
    'NtCreateThreadEx': {'score': 50, 'category': 'Injection', 'risk': 'critical'},
    'RtlCreateUserThread': {'score': 48, 'category': 'Injection', 'risk': 'critical'},
    'OpenProcess': {'score': 22, 'category': 'Process', 'risk': 'medium'},
    'CreateProcess': {'score': 18, 'category': 'Process', 'risk': 'medium'},
    'CreateProcessA': {'score': 18, 'category': 'Process', 'risk': 'medium'},
    'CreateProcessW': {'score': 18, 'category': 'Process', 'risk': 'medium'},
    'TerminateProcess': {'score': 24, 'category': 'Process', 'risk': 'medium'},
    'SuspendThread': {'score': 32, 'category': 'Injection', 'risk': 'high'},
    'ResumeThread': {'score': 18, 'category': 'Injection', 'risk': 'medium'},
    'QueueUserAPC': {'score': 44, 'category': 'Injection', 'risk': 'critical'},
    'SetThreadContext': {'score': 42, 'category': 'Injection', 'risk': 'critical'},
    'GetThreadContext': {'score': 30, 'category': 'Injection', 'risk': 'high'},
    'NtUnmapViewOfSection': {'score': 35, 'category': 'Injection', 'risk': 'critical'},
    'LoadLibrary': {'score': 15, 'category': 'Dynamic', 'risk': 'medium'},
    'LoadLibraryA': {'score': 15, 'category': 'Dynamic', 'risk': 'medium'},
    'LoadLibraryW': {'score': 15, 'category': 'Dynamic', 'risk': 'medium'},
    'LoadLibraryEx': {'score': 15, 'category': 'Dynamic', 'risk': 'medium'},
    'GetProcAddress': {'score': 15, 'category': 'Dynamic', 'risk': 'medium'},
    'LdrLoadDll': {'score': 25, 'category': 'Dynamic', 'risk': 'high'},
    'LdrGetProcedureAddress': {'score': 25, 'category': 'Dynamic', 'risk': 'high'},
    'CryptProtectData': {'score': 35, 'category': 'Crypto', 'risk': 'high'},
    'CryptUnprotectData': {'score': 45, 'category': 'Stealer', 'risk': 'critical'},
    'CryptEncrypt': {'score': 28, 'category': 'Crypto', 'risk': 'high'},
    'CryptDecrypt': {'score': 28, 'category': 'Crypto', 'risk': 'high'},
    'CryptGenKey': {'score': 20, 'category': 'Crypto', 'risk': 'medium'},
    'CryptAcquireContext': {'score': 15, 'category': 'Crypto', 'risk': 'medium'},
    'CryptImportKey': {'score': 20, 'category': 'Crypto', 'risk': 'medium'},
    'CryptExportKey': {'score': 25, 'category': 'Crypto', 'risk': 'high'},
    'BCryptEncrypt': {'score': 25, 'category': 'Crypto', 'risk': 'high'},
    'BCryptDecrypt': {'score': 25, 'category': 'Crypto', 'risk': 'high'},
    'InternetOpen': {'score': 15, 'category': 'Network', 'risk': 'medium'},
    'InternetOpenA': {'score': 15, 'category': 'Network', 'risk': 'medium'},
    'InternetOpenW': {'score': 15, 'category': 'Network', 'risk': 'medium'},
    'InternetOpenUrl': {'score': 20, 'category': 'Network', 'risk': 'medium'},
    'InternetConnect': {'score': 20, 'category': 'Network', 'risk': 'medium'},
    'InternetReadFile': {'score': 15, 'category': 'Network', 'risk': 'medium'},
    'HttpSendRequest': {'score': 20, 'category': 'Network', 'risk': 'medium'},
    'HttpOpenRequest': {'score': 15, 'category': 'Network', 'risk': 'medium'},
    'URLDownloadToFile': {'score': 40, 'category': 'Downloader', 'risk': 'critical'},
    'URLDownloadToFileA': {'score': 40, 'category': 'Downloader', 'risk': 'critical'},
    'URLDownloadToFileW': {'score': 40, 'category': 'Downloader', 'risk': 'critical'},
    'URLDownloadToCacheFile': {'score': 35, 'category': 'Downloader', 'risk': 'high'},
    'WinHttpOpen': {'score': 15, 'category': 'Network', 'risk': 'medium'},
    'WinHttpConnect': {'score': 15, 'category': 'Network', 'risk': 'medium'},
    'WinHttpSendRequest': {'score': 20, 'category': 'Network', 'risk': 'medium'},
    'WSAStartup': {'score': 10, 'category': 'Network', 'risk': 'low'},
    'socket': {'score': 10, 'category': 'Network', 'risk': 'low'},
    'connect': {'score': 15, 'category': 'Network', 'risk': 'medium'},
    'send': {'score': 10, 'category': 'Network', 'risk': 'low'},
    'recv': {'score': 10, 'category': 'Network', 'risk': 'low'},
    'RegSetValue': {'score': 25, 'category': 'Persistence', 'risk': 'medium'},
    'RegSetValueEx': {'score': 25, 'category': 'Persistence', 'risk': 'medium'},
    'RegSetValueExA': {'score': 25, 'category': 'Persistence', 'risk': 'medium'},
    'RegSetValueExW': {'score': 25, 'category': 'Persistence', 'risk': 'medium'},
    'RegCreateKey': {'score': 15, 'category': 'Registry', 'risk': 'medium'},
    'RegCreateKeyEx': {'score': 15, 'category': 'Registry', 'risk': 'medium'},
    'RegDeleteKey': {'score': 20, 'category': 'Registry', 'risk': 'medium'},
    'RegDeleteValue': {'score': 20, 'category': 'Registry', 'risk': 'medium'},
    'CreateService': {'score': 38, 'category': 'Persistence', 'risk': 'high'},
    'CreateServiceA': {'score': 38, 'category': 'Persistence', 'risk': 'high'},
    'CreateServiceW': {'score': 38, 'category': 'Persistence', 'risk': 'high'},
    'StartService': {'score': 32, 'category': 'Persistence', 'risk': 'high'},
    'SetWindowsHookEx': {'score': 40, 'category': 'Hooking', 'risk': 'critical'},
    'SetWindowsHookExA': {'score': 40, 'category': 'Hooking', 'risk': 'critical'},
    'SetWindowsHookExW': {'score': 40, 'category': 'Hooking', 'risk': 'critical'},
    'ShellExecute': {'score': 20, 'category': 'Execution', 'risk': 'medium'},
    'ShellExecuteA': {'score': 20, 'category': 'Execution', 'risk': 'medium'},
    'ShellExecuteW': {'score': 20, 'category': 'Execution', 'risk': 'medium'},
    'ShellExecuteEx': {'score': 25, 'category': 'Execution', 'risk': 'high'},
    'WinExec': {'score': 25, 'category': 'Execution', 'risk': 'high'},
    'IsDebuggerPresent': {'score': 35, 'category': 'AntiDebug', 'risk': 'high'},
    'CheckRemoteDebuggerPresent': {'score': 42, 'category': 'AntiDebug', 'risk': 'critical'},
    'NtQueryInformationProcess': {'score': 32, 'category': 'AntiDebug', 'risk': 'high'},
    'NtSetInformationThread': {'score': 38, 'category': 'AntiDebug', 'risk': 'high'},
    'OutputDebugString': {'score': 15, 'category': 'AntiDebug', 'risk': 'medium'},
    'AdjustTokenPrivileges': {'score': 30, 'category': 'Privilege', 'risk': 'high'},
    'OpenProcessToken': {'score': 20, 'category': 'Privilege', 'risk': 'medium'},
    'LookupPrivilegeValue': {'score': 15, 'category': 'Privilege', 'risk': 'medium'},
    'ImpersonateLoggedOnUser': {'score': 35, 'category': 'Privilege', 'risk': 'critical'},
    'GetAsyncKeyState': {'score': 45, 'category': 'Keylogger', 'risk': 'critical'},
    'GetKeyState': {'score': 32, 'category': 'Keylogger', 'risk': 'high'},
    'GetKeyboardState': {'score': 38, 'category': 'Keylogger', 'risk': 'high'},
    'GetClipboardData': {'score': 30, 'category': 'Stealer', 'risk': 'high'},
    'SetClipboardData': {'score': 20, 'category': 'Stealer', 'risk': 'medium'},
    'BitBlt': {'score': 20, 'category': 'Screenshot', 'risk': 'medium'},
    'GetDC': {'score': 10, 'category': 'Screenshot', 'risk': 'low'},
    'CreateCompatibleDC': {'score': 10, 'category': 'Screenshot', 'risk': 'low'},
    'NetShareEnum': {'score': 25, 'category': 'Recon', 'risk': 'high'},
    'NetServerEnum': {'score': 25, 'category': 'Recon', 'risk': 'high'},
    'NetUserEnum': {'score': 25, 'category': 'Recon', 'risk': 'high'},
    'CreateToolhelp32Snapshot': {'score': 15, 'category': 'Recon', 'risk': 'medium'},
    'Process32First': {'score': 15, 'category': 'Recon', 'risk': 'medium'},
    'Process32Next': {'score': 15, 'category': 'Recon', 'risk': 'medium'},
    'NtQuerySystemInformation': {'score': 20, 'category': 'Recon', 'risk': 'medium'},
    'MiniDumpWriteDump': {'score': 55, 'category': 'Credential', 'risk': 'critical'},
    'CreateFileMapping': {'score': 20, 'category': 'Memory', 'risk': 'medium'},
    'MapViewOfFile': {'score': 20, 'category': 'Memory', 'risk': 'medium'},
    'NtMapViewOfSection': {'score': 32, 'category': 'Injection', 'risk': 'high'},
}

SUSPICIOUS_DLLS = {
    'ntdll.dll': {'score': 8, 'note': 'Native API'},
    'ws2_32.dll': {'score': 12, 'note': 'Sockets'},
    'wininet.dll': {'score': 14, 'note': 'Internet'},
    'winhttp.dll': {'score': 14, 'note': 'HTTP'},
    'crypt32.dll': {'score': 18, 'note': 'Crypto'},
    'advapi32.dll': {'score': 8, 'note': 'Advanced API'},
    'urlmon.dll': {'score': 25, 'note': 'URL download'},
    'psapi.dll': {'score': 18, 'note': 'Process enum'},
    'vaultcli.dll': {'score': 35, 'note': 'Credential vault'},
    'cfgmgr32.dll': {'score': 15, 'note': 'Device config'},
    'comsvcs.dll': {'score': 20, 'note': 'COM services'},
    'dbghelp.dll': {'score': 25, 'note': 'Debug/dump'},
    'samlib.dll': {'score': 30, 'note': 'SAM database'},
    'secur32.dll': {'score': 15, 'note': 'Security'},
    'wtsapi32.dll': {'score': 15, 'note': 'Terminal services'},
    'netapi32.dll': {'score': 15, 'note': 'Network management'},
    'mpr.dll': {'score': 15, 'note': 'Network provider'},
    'shlwapi.dll': {'score': 5, 'note': 'Shell utilities'},
    'cabinet.dll': {'score': 10, 'note': 'Cabinet files'},
    'imagehlp.dll': {'score': 15, 'note': 'Image manipulation'},
}

PACKER_SIGNATURES = {
    'UPX': [b'UPX0', b'UPX1', b'UPX!', b'UPX2'],
    'ASPack': [b'.aspack', b'ASPack', b'.adata'],
    'PECompact': [b'PEC2', b'PECompact2'],
    'Themida': [b'.themida', b'Themida'],
    'VMProtect': [b'.vmp0', b'.vmp1', b'.vmp2', b'VMProtect'],
    'MPRESS': [b'.MPRESS1', b'.MPRESS2'],
    'Petite': [b'.petite', b'petite'],
    'NSPack': [b'.nsp0', b'.nsp1', b'.nsp2', b'nsPack'],
    'Enigma': [b'.enigma', b'.enigma1', b'.enigma2'],
    'Obsidium': [b'.obsidium'],
    'Armadillo': [b'.text1', b'.adata', b'.data1'],
    'ASProtect': [b'.aspr', b'.asprotect'],
    'ExeStealth': [b'ExeStealth'],
    'FSG': [b'FSG!'],
    'MEW': [b'MEW'],
    'NsPack': [b'NsPack'],
    'PELock': [b'PELock'],
    'PolyEnE': [b'PolyEnE'],
    'RLPack': [b'.packed', b'RLPack'],
    'Upack': [b'.Upack'],
    'WinUpack': [b'.Upack'],
    'yoda': [b'yC', b'yoda'],
    'Confuser': [b'Confuser'],
    '.NET Reactor': [b'.reactor'],
    'SmartAssembly': [b'SmartAssembly'],
    'Dotfuscator': [b'Dotfuscator'],
    'Eazfuscator': [b'Eazfuscator'],
    'Babel': [b'Babel'],
    'Agile.NET': [b'Agile.NET'],
    'Crypto Obfuscator': [b'CryptoObfuscator'],
}

MITRE_MAPPING = {
    'Process Injection': 'T1055',
    'APC Injection': 'T1055.004',
    'Process Hollowing': 'T1055.012',
    'Dynamic API Resolution': 'T1027.007',
    'Packed Binary': 'T1027.002',
    'Anti-Debugging': 'T1622',
    'Anti-VM': 'T1497',
    'Credential Dumping': 'T1003',
    'LSASS Memory': 'T1003.001',
    'Keylogging': 'T1056.001',
    'Screen Capture': 'T1113',
    'Clipboard Data': 'T1115',
    'Registry Persistence': 'T1547.001',
    'Service Persistence': 'T1543.003',
    'Scheduled Task': 'T1053.005',
    'Network Communication': 'T1071',
    'HTTP C2': 'T1071.001',
    'DNS C2': 'T1071.004',
    'File Download': 'T1105',
    'Token Manipulation': 'T1134',
    'Data Encrypted': 'T1486',
    'Obfuscated Files': 'T1027',
    'Deobfuscate/Decode': 'T1140',
    'System Info Discovery': 'T1082',
    'Process Discovery': 'T1057',
    'File Deletion': 'T1070.004',
    'Timestomp': 'T1070.006',
    'Code Signing': 'T1553.002',
}


# ============================================================================
# MAIN ANALYZER CLASS
# ============================================================================

class MalwareScanEngine:
    def __init__(self, filepath: str, vt_api_key: Optional[str] = None, yara_rules_path: Optional[str] = None):
        self.filepath = filepath
        self.filename = os.path.basename(filepath)
        self.pe: Optional[pefile.PE] = None
        self.file_data: Optional[mmap.mmap] = None
        self.raw_data: bytes = b''
        self.yara_rules = None
        self.all_strings: Set[str] = set()
        self.all_apis: Set[str] = set()

        # VirusTotal client for family detection
        self.vt_client = VirusTotalClient(vt_api_key)

        if HAS_YARA and yara_rules_path and os.path.exists(yara_rules_path):
            try:
                self.yara_rules = yara.compile(yara_rules_path)
            except Exception as e:
                print(f"[!] YARA Compile Error: {e}")

        self.report: Dict[str, Any] = {
            'meta': {'analyzer_version': '4.1.2', 'analysis_time': datetime.now(timezone.utc).isoformat()},
            'file_type': {'magic': None, 'category': None, 'details': {}},
            'hashes': {},
            'headers': {},
            'rich_header': {'present': False, 'entries': [], 'checksum': None, 'compiler_info': []},
            'authenticode': {'signed': False, 'valid': False, 'signer': None, 'issuer': None, 'serial': None, 'timestamp': None, 'warnings': []},
            'sections': [],
            'imports': {},
            'exports': [],
            'resources': [],
            'embedded_files': [],
            'strings': {
                'urls': set(), 'ips': set(), 'domains': set(), 'files': set(),
                'registry': set(), 'suspicious': set(), 'base64': set(),
                'xor_candidates': set(), 'crypto_wallets': set(), 'c2_indicators': set()
            },
            'disassembly': {'entry_point': [], 'suspicious_patterns': []},
            'control_flow': {'shellcode_patterns': [], 'anti_disasm': [], 'code_caves': []},
            'packer_detection': [],
            'anomalies': [],
            'capabilities': [],
            'mitre_techniques': set(),
            'api_categories': defaultdict(list),
            'entropy': {'overall': 0.0, 'sections': {}, 'graph': []},
            'yara_matches': [],
            'malware_family': {
                'vt_result': {},
                'family': None,
                'type': None,
                'tags': [],
                'detection_ratio': None,
                'confidence': 'unknown',
            },
            'score': 0,
            'verdict': 'Clean',
            'risk_level': 'LOW',
            'summary': [],
        }

    def _calculate_entropy(self, data: bytes) -> float:
        if not data:
            return 0.0
        counter = Counter(data)
        length = len(data)
        entropy = sum(-(count/length) * math.log2(count/length) for count in counter.values() if count > 0)
        return round(entropy, 4)

    def _human_size(self, size: int) -> str:
        for unit in ['B', 'KB', 'MB', 'GB']:
            if size < 1024:
                return f"{size:.2f} {unit}"
            size /= 1024
        return f"{size:.2f} TB"

    def _detect_file_type(self, data: bytes) -> Tuple[str, str]:
        """Detect file type using magic bytes"""
        for signature, (file_type, category) in FILE_SIGNATURES.items():
            if data.startswith(signature):
                return file_type, category
        try:
            data[:1024].decode('utf-8')
            return 'Text File', 'text'
        except:
            pass
        return 'Unknown', 'unknown'

    def detect_file_type(self):
        """Analyze file type and detect embedded files"""
        file_type, category = self._detect_file_type(self.raw_data)

        self.report['file_type'] = {
            'magic': file_type,
            'category': category,
            'details': {
                'is_pe': file_type == 'PE Executable',
                'is_dll': bool(self.pe.FILE_HEADER.Characteristics & 0x2000) if self.pe else False,
                'is_driver': bool(self.pe.OPTIONAL_HEADER.Subsystem == 1) if self.pe else False,
                'is_gui': bool(self.pe.OPTIONAL_HEADER.Subsystem == 2) if self.pe else False,
                'is_console': bool(self.pe.OPTIONAL_HEADER.Subsystem == 3) if self.pe else False,
                'is_64bit': self.pe.FILE_HEADER.Machine == 0x8664 if self.pe else False,
            }
        }
        self._scan_embedded_files()

    def _scan_embedded_files(self):
        """Scan for embedded files within the binary"""
        for signature, (file_type, category) in FILE_SIGNATURES.items():
            if signature == b'MZ':
                continue
            offset = 0
            while True:
                pos = self.raw_data.find(signature, offset)
                if pos == -1:
                    break
                if pos < 100:
                    offset = pos + 1
                    continue
                self.report['embedded_files'].append({
                    'type': file_type,
                    'category': category,
                    'offset': hex(pos),
                    'offset_decimal': pos,
                })
                offset = pos + 1
                if len(self.report['embedded_files']) > 50:
                    break

        if self.report['embedded_files']:
            self.report['score'] += min(len(self.report['embedded_files']) * 10, 30)
            self.report['anomalies'].append({
                'type': 'Embedded Files',
                'description': f"Found {len(self.report['embedded_files'])} embedded file(s)",
                'severity': 'high'
            })

    def analyze_rich_header(self):
        """Extract and analyze Rich header for compiler fingerprinting"""
        try:
            rich_offset = self.raw_data.find(b'Rich')
            if rich_offset == -1:
                return

            xor_key = struct.unpack('<I', self.raw_data[rich_offset + 4:rich_offset + 8])[0]

            dans_offset = -1
            for i in range(rich_offset - 4, 0x80, -4):
                dword = struct.unpack('<I', self.raw_data[i:i+4])[0]
                if dword ^ xor_key == 0x536E6144:
                    dans_offset = i
                    break

            if dans_offset == -1:
                return

            self.report['rich_header']['present'] = True
            self.report['rich_header']['checksum'] = hex(xor_key)

            entries = []
            for i in range(dans_offset + 16, rich_offset, 8):
                comp_id = struct.unpack('<I', self.raw_data[i:i+4])[0] ^ xor_key
                count = struct.unpack('<I', self.raw_data[i+4:i+8])[0] ^ xor_key

                if comp_id == 0 and count == 0:
                    continue

                product_id = (comp_id >> 16) & 0xFFFF
                build_id = comp_id & 0xFFFF
                product_name = RICH_PRODUCT_IDS.get(product_id, f'Unknown (0x{product_id:04x})')

                entries.append({
                    'product_id': product_id,
                    'build_id': build_id,
                    'count': count,
                    'product_name': product_name,
                })

            self.report['rich_header']['entries'] = entries

            compilers = set()
            linkers = set()
            for entry in entries:
                name = entry['product_name'].lower()
                if 'utc' in name or 'masm' in name:
                    compilers.add(entry['product_name'])
                elif 'linker' in name:
                    linkers.add(entry['product_name'])

            self.report['rich_header']['compiler_info'] = {
                'compilers': list(compilers),
                'linkers': list(linkers),
            }

            if not entries:
                self.report['anomalies'].append({
                    'type': 'Empty Rich Header',
                    'description': 'Rich header present but empty (possible tampering)',
                    'severity': 'medium'
                })
        except Exception:
            pass

    def analyze_authenticode(self):
        """Analyze digital signature (Authenticode)"""
        try:
            security_dir = self.pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_SECURITY']]

            if security_dir.VirtualAddress == 0 or security_dir.Size == 0:
                self.report['authenticode']['signed'] = False
                return

            self.report['authenticode']['signed'] = True

            cert_offset = security_dir.VirtualAddress
            cert_size = security_dir.Size

            if cert_offset + cert_size <= len(self.raw_data):
                cert_data = self.raw_data[cert_offset:cert_offset + cert_size]

                if len(cert_data) >= 8:
                    dwLength = struct.unpack('<I', cert_data[0:4])[0]
                    wRevision = struct.unpack('<H', cert_data[4:6])[0]
                    wCertificateType = struct.unpack('<H', cert_data[6:8])[0]

                    self.report['authenticode']['details'] = {
                        'length': dwLength,
                        'revision': hex(wRevision),
                        'type': 'PKCS#7' if wCertificateType == 2 else f'Unknown ({wCertificateType})',
                    }

                    pkcs7_data = cert_data[8:]
                    self._parse_pkcs7_basic(pkcs7_data)

            self._check_signature_anomalies()
        except Exception as e:
            self.report['authenticode']['error'] = str(e)

    def _parse_pkcs7_basic(self, data: bytes):
        """Basic PKCS#7 parsing to extract signer information"""
        try:
            cert_strings = re.findall(rb'[\x20-\x7e]{4,}', data)
            for s in cert_strings:
                try:
                    decoded = s.decode('utf-8', errors='ignore')
                    if 'Microsoft' in decoded or 'Verisign' in decoded or 'DigiCert' in decoded:
                        if not self.report['authenticode'].get('issuer'):
                            self.report['authenticode']['issuer'] = decoded[:100]
                    if re.match(r'^[0-9a-fA-F]{16,}$', decoded):
                        if not self.report['authenticode'].get('serial'):
                            self.report['authenticode']['serial'] = decoded[:40]
                except:
                    pass
        except Exception:
            pass

    def _check_signature_anomalies(self):
        """Check for signature-related anomalies"""
        warnings = []
        try:
            security_dir = self.pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_SECURITY']]
            if security_dir.VirtualAddress > 0:
                sig_end = security_dir.VirtualAddress + security_dir.Size
                if sig_end < len(self.raw_data):
                    extra_data = len(self.raw_data) - sig_end
                    if extra_data > 0:
                        warnings.append(f"Data appended after signature ({extra_data} bytes)")
                        self.report['score'] += 15
        except:
            pass

        stolen_cert_indicators = ['NVIDIA', 'Realtek', 'JMicron', 'C-Media', 'test', 'debug', 'sample']
        issuer = self.report['authenticode'].get('issuer', '')
        signer = self.report['authenticode'].get('signer', '')

        for indicator in stolen_cert_indicators:
            if indicator.lower() in issuer.lower() or indicator.lower() in signer.lower():
                warnings.append(f"Potentially suspicious certificate: contains '{indicator}'")
                self.report['score'] += 10

        self.report['authenticode']['warnings'] = warnings

    def parse_embedded_strings(self):
        """Advanced string extraction with Base64, XOR, crypto wallets, C2 detection"""
        ascii_strings = re.findall(b'[\x20-\x7e]{4,}', self.raw_data)
        wide_strings = re.findall(b'(?:[\x20-\x7e]\x00){4,}', self.raw_data)

        for s in ascii_strings:
            self.all_strings.add(s.decode('utf-8', errors='ignore'))
        for s in wide_strings:
            self.all_strings.add(s.decode('utf-16-le', errors='ignore'))

        patterns = {
            'urls': r'https?://[a-zA-Z0-9\-\._~:/?#\[\]@!$&\'()*+,;=%]+',
            'ips': r'\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b',
            'domains': r'\b[a-zA-Z0-9][-a-zA-Z0-9]*\.(com|net|org|io|ru|cn|tk|xyz|top|info|biz|onion)\b',
            'files': r'[a-zA-Z]:\\(?:[^\\/:*?"<>|\r\n]+\\)*[^\\/:*?"<>|\r\n]*\.(exe|dll|bat|cmd|ps1|vbs|sys|tmp|dat)',
            'registry': r'(HKEY_[A-Z_]+|HKLM|HKCU|HKCR|HKU|HKCC)\\[a-zA-Z0-9\\_ ]+',
        }

        suspicious_keywords = [
            'password', 'credential', 'keylog', 'ransom', 'encrypt', 'decrypt',
            'mimikatz', 'shellcode', 'inject', 'payload', 'cmd.exe', 'powershell',
            'bitcoin', 'wallet', 'botnet', 'backdoor', 'trojan', 'rootkit',
            'exploit', 'vulnerability', 'bypass', 'elevate', 'privilege',
            'lsass', 'sam', 'ntds', 'shadow', 'dump', 'steal', 'exfil',
        ]

        for s in self.all_strings:
            if len(s) > 500:
                continue

            for category, pattern in patterns.items():
                for match in re.findall(pattern, s, re.IGNORECASE):
                    if isinstance(match, tuple):
                        match = match[0]
                    if category == 'ips' and match.startswith(('0.', '127.', '255.', '192.168.', '10.', '172.16.')):
                        continue
                    self.report['strings'][category].add(match if category != 'domains' else s)

            for keyword in suspicious_keywords:
                if keyword in s.lower():
                    self.report['strings']['suspicious'].add(s[:100])
                    break

            self._detect_base64(s)
            self._detect_crypto_wallets(s)
            self._detect_c2_indicators(s)

        self._detect_xor_strings()

        if self.report['strings']['urls']:
            self.report['score'] += min(len(self.report['strings']['urls']) * 5, 20)
        if self.report['strings']['suspicious']:
            self.report['score'] += min(len(self.report['strings']['suspicious']) * 3, 25)
        if self.report['strings']['crypto_wallets']:
            self.report['score'] += 20
            self.report['mitre_techniques'].add('T1496')
        if self.report['strings']['c2_indicators']:
            self.report['score'] += 25
            self.report['mitre_techniques'].add('T1071')

    def _detect_base64(self, s: str):
        """Detect and decode Base64 strings"""
        b64_pattern = r'^[A-Za-z0-9+/]{20,}={0,2}$'

        if re.match(b64_pattern, s) and len(s) >= 20:
            try:
                decoded = base64.b64decode(s)
                if len(decoded) >= 4:
                    if decoded[:2] == b'MZ':
                        self.report['strings']['base64'].add(f"[PE EXECUTABLE] {s[:50]}...")
                        self.report['score'] += 30
                        self.report['anomalies'].append({
                            'type': 'Base64 Encoded PE',
                            'description': 'Base64 string decodes to PE executable',
                            'severity': 'critical'
                        })
                        return
                    try:
                        text = decoded.decode('utf-8', errors='strict')
                        if len(text) >= 10 and text.isprintable():
                            self.report['strings']['base64'].add(f"{s[:30]}... -> {text[:50]}")
                    except:
                        entropy = self._calculate_entropy(decoded)
                        if entropy > 5.5:
                            self.report['strings']['base64'].add(f"[HIGH ENTROPY] {s[:50]}...")
                            self.report['score'] += 15
            except:
                pass

    def _detect_xor_strings(self):
        """Detect potential XOR-encoded strings"""
        for key in range(1, 256):
            if key in [0x00, 0xFF]:
                continue

            for offset in range(0, min(len(self.raw_data), 50000), 1000):
                chunk = self.raw_data[offset:offset + 100]
                decoded = bytes([b ^ key for b in chunk])

                strings = re.findall(rb'[\x20-\x7e]{8,}', decoded)
                for s in strings:
                    try:
                        text = s.decode('utf-8')
                        suspicious = ['http', 'cmd', 'powershell', 'password', '.exe', '.dll', 'kernel32']
                        for sus in suspicious:
                            if sus in text.lower():
                                self.report['strings']['xor_candidates'].add(
                                    f"XOR key 0x{key:02X} @ {hex(offset)}: {text[:50]}"
                                )
                                self.report['score'] += 10
                                self.report['mitre_techniques'].add('T1140')
                                break
                    except:
                        pass

            if len(self.report['strings']['xor_candidates']) >= 10:
                break

    def _detect_crypto_wallets(self, s: str):
        """Detect cryptocurrency wallet addresses"""
        for crypto_type, pattern in CRYPTO_PATTERNS.items():
            matches = re.findall(pattern, s)
            for match in matches:
                if len(match) >= 20:
                    self.report['strings']['crypto_wallets'].add(f"[{crypto_type}] {match}")

    def _detect_c2_indicators(self, s: str):
        """Detect C2 communication indicators"""
        for c2_type, patterns in C2_PATTERNS.items():
            for pattern in patterns:
                if re.search(pattern, s, re.IGNORECASE):
                    self.report['strings']['c2_indicators'].add(f"[{c2_type}] {s[:80]}")
                    break

    def inspect_code_patterns(self):
        """Analyze control flow for shellcode, anti-disassembly, and code caves"""
        # Detect shellcode patterns
        for name, pattern in SHELLCODE_PATTERNS.items():
            matches = list(re.finditer(pattern, self.raw_data))
            if matches:
                for match in matches[:5]:
                    self.report['control_flow']['shellcode_patterns'].append({
                        'pattern': name,
                        'offset': hex(match.start()),
                        'data': match.group().hex()[:40],
                    })
                self.report['score'] += 20
                self.report['mitre_techniques'].add('T1055')

        # Detect anti-disassembly patterns
        for name, pattern in ANTI_DISASM_PATTERNS.items():
            matches = list(re.finditer(pattern, self.raw_data))
            if matches:
                for match in matches[:3]:
                    self.report['control_flow']['anti_disasm'].append({
                        'technique': name,
                        'offset': hex(match.start()),
                    })
                self.report['score'] += 15
                self.report['mitre_techniques'].add('T1027')

        # Detect code caves (large zero regions in executable sections)
        if self.pe:
            for section in self.pe.sections:
                if section.Characteristics & 0x20000000:  # IMAGE_SCN_MEM_EXECUTE
                    data = section.get_data()
                    zero_runs = re.finditer(rb'\x00{100,}', data)
                    for run in zero_runs:
                        cave_size = run.end() - run.start()
                        if cave_size >= 100:
                            self.report['control_flow']['code_caves'].append({
                                'section': section.Name.decode().strip('\x00'),
                                'offset': hex(section.VirtualAddress + run.start()),
                                'size': cave_size,
                            })

        if self.report['control_flow']['shellcode_patterns']:
            self.report['capabilities'].append('Shellcode Patterns Detected')
        if self.report['control_flow']['anti_disasm']:
            self.report['capabilities'].append('Anti-Disassembly Techniques')
        if self.report['control_flow']['code_caves']:
            self.report['capabilities'].append('Code Caves Present')

    def analyze_headers(self):
        """Analyze PE headers"""
        if not self.pe:
            return

        try:
            compile_time = datetime.fromtimestamp(self.pe.FILE_HEADER.TimeDateStamp, tz=timezone.utc)
        except:
            compile_time = None

        self.report['headers'] = {
            'machine': hex(self.pe.FILE_HEADER.Machine),
            'machine_type': '64-bit' if self.pe.FILE_HEADER.Machine == 0x8664 else '32-bit',
            'compile_time': compile_time.isoformat() if compile_time else 'Invalid',
            'compile_timestamp': self.pe.FILE_HEADER.TimeDateStamp,
            'subsystem': self.pe.OPTIONAL_HEADER.Subsystem,
            'dll_characteristics': hex(self.pe.OPTIONAL_HEADER.DllCharacteristics),
            'entry_point': hex(self.pe.OPTIONAL_HEADER.AddressOfEntryPoint),
            'image_base': hex(self.pe.OPTIONAL_HEADER.ImageBase),
            'section_alignment': self.pe.OPTIONAL_HEADER.SectionAlignment,
            'file_alignment': self.pe.OPTIONAL_HEADER.FileAlignment,
            'size_of_image': self.pe.OPTIONAL_HEADER.SizeOfImage,
            'checksum': hex(self.pe.OPTIONAL_HEADER.CheckSum),
            'number_of_sections': self.pe.FILE_HEADER.NumberOfSections,
        }

        # Check for timestamp anomalies
        if compile_time:
            now = datetime.now(timezone.utc)
            if compile_time > now:
                self.report['anomalies'].append({
                    'type': 'Future Timestamp',
                    'description': f'Compile time is in the future: {compile_time}',
                    'severity': 'high'
                })
                self.report['score'] += 20
            elif compile_time.year < 2000:
                self.report['anomalies'].append({
                    'type': 'Ancient Timestamp',
                    'description': f'Suspiciously old compile time: {compile_time}',
                    'severity': 'medium'
                })
                self.report['score'] += 10

    def analyze_sections(self):
        """Analyze PE sections"""
        if not self.pe:
            return

        for section in self.pe.sections:
            try:
                name = section.Name.decode('utf-8', errors='ignore').strip('\x00')
            except:
                name = str(section.Name)

            data = section.get_data()
            entropy = self._calculate_entropy(data)

            section_info = {
                'name': name,
                'virtual_address': hex(section.VirtualAddress),
                'virtual_size': section.Misc_VirtualSize,
                'raw_size': section.SizeOfRawData,
                'entropy': entropy,
                'characteristics': hex(section.Characteristics),
                'executable': bool(section.Characteristics & 0x20000000),
                'writable': bool(section.Characteristics & 0x80000000),
                'readable': bool(section.Characteristics & 0x40000000),
            }

            self.report['sections'].append(section_info)
            self.report['entropy']['sections'][name] = entropy

            # Check for anomalies
            if entropy > 7.2:
                self.report['anomalies'].append({
                    'type': 'High Entropy Section',
                    'description': f"Section '{name}' has entropy {entropy:.2f} (likely packed/encrypted)",
                    'severity': 'high'
                })
                self.report['score'] += 15

            if section.Characteristics & 0x20000000 and section.Characteristics & 0x80000000:
                self.report['anomalies'].append({
                    'type': 'RWX Section',
                    'description': f"Section '{name}' is Read-Write-Execute",
                    'severity': 'high'
                })
                self.report['score'] += 20

    def analyze_imports(self):
        """Analyze import table"""
        if not self.pe or not hasattr(self.pe, 'DIRECTORY_ENTRY_IMPORT'):
            return

        for entry in self.pe.DIRECTORY_ENTRY_IMPORT:
            dll_name = entry.dll.decode('utf-8', errors='ignore').lower()
            imports = []

            for imp in entry.imports:
                if imp.name:
                    api_name = imp.name.decode('utf-8', errors='ignore')
                    imports.append(api_name)
                    self.all_apis.add(api_name)

                    if api_name in SUSPICIOUS_APIS:
                        info = SUSPICIOUS_APIS[api_name]
                        self.report['score'] += info['score']
                        self.report['api_categories'][info['category']].append(api_name)

            self.report['imports'][dll_name] = imports

            if dll_name in SUSPICIOUS_DLLS:
                self.report['score'] += SUSPICIOUS_DLLS[dll_name]['score']

    def analyze_exports(self):
        """Analyze export table"""
        if not self.pe or not hasattr(self.pe, 'DIRECTORY_ENTRY_EXPORT'):
            return

        for exp in self.pe.DIRECTORY_ENTRY_EXPORT.symbols:
            if exp.name:
                self.report['exports'].append({
                    'name': exp.name.decode('utf-8', errors='ignore'),
                    'ordinal': exp.ordinal,
                    'address': hex(exp.address) if exp.address else None,
                })

    def analyze_resources(self):
        """Analyze PE resources"""
        if not self.pe or not hasattr(self.pe, 'DIRECTORY_ENTRY_RESOURCE'):
            return

        def parse_resources(entry, level=0, path=""):
            if hasattr(entry, 'directory'):
                for e in entry.directory.entries:
                    if hasattr(e, 'name') and e.name:
                        new_path = f"{path}/{e.name}"
                    elif hasattr(e, 'id'):
                        new_path = f"{path}/{e.id}"
                    else:
                        new_path = path
                    parse_resources(e, level + 1, new_path)
            elif hasattr(entry, 'data'):
                data = self.pe.get_data(entry.data.struct.OffsetToData, entry.data.struct.Size)
                entropy = self._calculate_entropy(data)
                file_type, _ = self._detect_file_type(data)

                self.report['resources'].append({
                    'path': path,
                    'size': entry.data.struct.Size,
                    'entropy': entropy,
                    'type': file_type,
                    'offset': hex(entry.data.struct.OffsetToData),
                })

                if file_type == 'PE Executable':
                    self.report['anomalies'].append({
                        'type': 'Embedded PE in Resource',
                        'description': f'PE executable found in resource: {path}',
                        'severity': 'critical'
                    })
                    self.report['score'] += 30

        for entry in self.pe.DIRECTORY_ENTRY_RESOURCE.entries:
            parse_resources(entry)

    def detect_packers(self):
        """Detect packers and protectors"""
        for packer, signatures in PACKER_SIGNATURES.items():
            for sig in signatures:
                if sig in self.raw_data:
                    self.report['packer_detection'].append({
                        'packer': packer,
                        'signature': sig.decode('utf-8', errors='ignore'),
                    })
                    self.report['score'] += 25
                    self.report['mitre_techniques'].add('T1027.002')
                    break

        # Check section names for packer indicators
        if self.pe:
            for section in self.pe.sections:
                name = section.Name.decode('utf-8', errors='ignore').strip('\x00').lower()
                for packer, sigs in PACKER_SIGNATURES.items():
                    for sig in sigs:
                        if sig.decode('utf-8', errors='ignore').lower() in name:
                            if not any(p['packer'] == packer for p in self.report['packer_detection']):
                                self.report['packer_detection'].append({
                                    'packer': packer,
                                    'signature': f'Section: {name}',
                                })
                                self.report['score'] += 20

    def scan_threat_indicators(self):
        """Detect malware capabilities based on API usage"""
        api_set = self.all_apis

        capability_rules = {
            'Process Injection': {
                'apis': ['WriteProcessMemory', 'VirtualAllocEx', 'CreateRemoteThread'],
                'required': 2,
                'mitre': 'T1055'
            },
            'Process Hollowing': {
                'apis': ['NtUnmapViewOfSection', 'SetThreadContext', 'ResumeThread'],
                'required': 2,
                'mitre': 'T1055.012'
            },
            'Credential Theft': {
                'apis': ['CryptUnprotectData', 'CredEnumerate', 'MiniDumpWriteDump'],
                'required': 1,
                'mitre': 'T1003'
            },
            'Keylogging': {
                'apis': ['GetAsyncKeyState', 'GetKeyState', 'SetWindowsHookEx'],
                'required': 1,
                'mitre': 'T1056.001'
            },
            'Screen Capture': {
                'apis': ['BitBlt', 'GetDC', 'CreateCompatibleDC'],
                'required': 2,
                'mitre': 'T1113'
            },
            'Network Communication': {
                'apis': ['InternetOpen', 'HttpSendRequest', 'WSAStartup', 'connect'],
                'required': 1,
                'mitre': 'T1071'
            },
            'File Download': {
                'apis': ['URLDownloadToFile', 'URLDownloadToFileA', 'URLDownloadToFileW'],
                'required': 1,
                'mitre': 'T1105'
            },
            'Registry Persistence': {
                'apis': ['RegSetValueEx', 'RegSetValueExA', 'RegSetValueExW'],
                'required': 1,
                'mitre': 'T1547.001'
            },
            'Service Persistence': {
                'apis': ['CreateService', 'CreateServiceA', 'CreateServiceW'],
                'required': 1,
                'mitre': 'T1543.003'
            },
            'Anti-Debugging': {
                'apis': ['IsDebuggerPresent', 'CheckRemoteDebuggerPresent', 'NtQueryInformationProcess'],
                'required': 1,
                'mitre': 'T1622'
            },
            'Privilege Escalation': {
                'apis': ['AdjustTokenPrivileges', 'ImpersonateLoggedOnUser', 'OpenProcessToken'],
                'required': 2,
                'mitre': 'T1134'
            },
            'Dynamic API Resolution': {
                'apis': ['GetProcAddress', 'LoadLibrary', 'LoadLibraryA'],
                'required': 2,
                'mitre': 'T1027.007'
            },
        }

        for capability, rule in capability_rules.items():
            matches = sum(1 for api in rule['apis'] if api in api_set)
            if matches >= rule['required']:
                self.report['capabilities'].append(capability)
                self.report['mitre_techniques'].add(rule['mitre'])

    def query_threat_database(self):
        """Query VirusTotal for malware family identification"""
        sha256 = self.report['hashes'].get('sha256', '')
        if not sha256:
            return

        vt_result = self.vt_client.get_family_info(sha256)
        self.report['malware_family']['vt_result'] = vt_result

        if vt_result.get('found'):
            self.report['malware_family']['family'] = vt_result.get('family')
            self.report['malware_family']['detection_ratio'] = vt_result.get('detection_ratio')
            self.report['malware_family']['tags'] = vt_result.get('tags', [])

            # Extract type from family categories
            family_types = vt_result.get('family_type', [])
            if family_types:
                self.report['malware_family']['type'] = family_types[0].get('value') if isinstance(family_types[0], dict) else family_types[0]

            # Set confidence based on detection ratio
            ratio = vt_result.get('detection_ratio', '0/0')
            try:
                detected, total = map(int, ratio.split('/'))
                if total > 0:
                    pct = (detected / total) * 100
                    if pct >= 50:
                        self.report['malware_family']['confidence'] = 'high'
                    elif pct >= 20:
                        self.report['malware_family']['confidence'] = 'medium'
                    else:
                        self.report['malware_family']['confidence'] = 'low'
            except:
                pass

    def disassemble_entry_point(self, num_instructions: int = 50):
      """Disassemble code at entry point"""
      if not HAS_CAPSTONE or not self.pe:
          return

      try:
          ep = self.pe.OPTIONAL_HEADER.AddressOfEntryPoint
          ep_offset = self.pe.get_offset_from_rva(ep)
          code = self.raw_data[ep_offset:ep_offset + 200]

          mode = CS_MODE_64 if self.pe.FILE_HEADER.Machine == 0x8664 else CS_MODE_32
          md = Cs(CS_ARCH_X86, mode)

          offset = 0
          for i, (address, size, mnemonic, op_str) in enumerate(md.disasm_lite(code, ep)):
              if i >= num_instructions:
                  break
              raw_bytes = code[offset:offset + size].hex()
              self.report['disassembly']['entry_point'].append({
                  'address': hex(address),
                  'bytes': raw_bytes,
                  'mnemonic': mnemonic,
                  'operands': op_str,
              })
              offset += size
      except Exception as e:
          self.report['disassembly']['error'] = str(e)

    def run_yara_scan(self):
        """Run YARA rules against the file"""
        if not self.yara_rules:
            return

        try:
            matches = self.yara_rules.match(data=self.raw_data)
            for match in matches:
                self.report['yara_matches'].append({
                    'rule': match.rule,
                    'tags': match.tags,
                    'meta': match.meta,
                })
                self.report['score'] += 20
        except Exception as e:
            self.report['yara_matches'].append({'error': str(e)})

    def calculate_hashes(self):
        """Calculate file hashes"""
        self.report['hashes'] = {
            'md5': hashlib.md5(self.raw_data).hexdigest(),
            'sha1': hashlib.sha1(self.raw_data).hexdigest(),
            'sha256': hashlib.sha256(self.raw_data).hexdigest(),
            'ssdeep': None,  # Requires ssdeep library
            'imphash': self.pe.get_imphash() if self.pe else None,
        }
        self.report['entropy']['overall'] = self._calculate_entropy(self.raw_data)

    def calculate_verdict(self):
        """Calculate final verdict based on score"""
        score = self.report['score']

        if score >= 150:
            self.report['verdict'] = 'Malicious'
            self.report['risk_level'] = 'CRITICAL'
        elif score >= 100:
            self.report['verdict'] = 'Likely Malicious'
            self.report['risk_level'] = 'HIGH'
        elif score >= 50:
            self.report['verdict'] = 'Suspicious'
            self.report['risk_level'] = 'MEDIUM'
        elif score >= 25:
            self.report['verdict'] = 'Potentially Unwanted'
            self.report['risk_level'] = 'LOW'
        else:
            self.report['verdict'] = 'Clean'
            self.report['risk_level'] = 'MINIMAL'

        # Generate summary
        if self.report['packer_detection']:
            self.report['summary'].append(f"Packed with: {', '.join(p['packer'] for p in self.report['packer_detection'])}")
        if self.report['capabilities']:
            self.report['summary'].append(f"Capabilities: {', '.join(self.report['capabilities'][:5])}")
        if self.report['malware_family']['family']:
            self.report['summary'].append(f"Family: {self.report['malware_family']['family']}")
        if self.report['anomalies']:
            self.report['summary'].append(f"Anomalies: {len(self.report['anomalies'])} detected")

    def analyze(self) -> Dict[str, Any]:
        """Run complete analysis"""
        print(f"\n[*] Analyzing: {self.filename}")
        print("=" * 60)

        # Load file
        try:
            with open(self.filepath, 'rb') as f:
                self.raw_data = f.read()
            self.report['meta']['file_size'] = len(self.raw_data)
            self.report['meta']['file_size_human'] = self._human_size(len(self.raw_data))
        except Exception as e:
            print(f"[!] Error reading file: {e}")
            return self.report

        # Try to parse as PE
        try:
            self.pe = pefile.PE(data=self.raw_data)
        except:
            self.pe = None

        # Run analysis modules
        print("[+] Calculating hashes...")
        self.calculate_hashes()

        print("[+] Detecting file type...")
        self.detect_file_type()

        if self.pe:
            print("[+] Analyzing PE headers...")
            self.analyze_headers()

            print("[+] Analyzing Rich header...")
            self.analyze_rich_header()

            print("[+] Analyzing Authenticode signature...")
            self.analyze_authenticode()

            print("[+] Analyzing sections...")
            self.analyze_sections()

            print("[+] Analyzing imports...")
            self.analyze_imports()

            print("[+] Analyzing exports...")
            self.analyze_exports()

            print("[+] Analyzing resources...")
            self.analyze_resources()

        print("[+] Extracting strings...")
        self.parse_embedded_strings()

        print("[+] Detecting packers...")
        self.detect_packers()

        print("[+] Analyzing control flow...")
        self.inspect_code_patterns()

        print("[+] Detecting capabilities...")
        self.scan_threat_indicators()

        print("[+] Disassembling entry point...")
        self.disassemble_entry_point()

        print("[+] Running YARA scan...")
        self.run_yara_scan()

        print("[+] Querying VirusTotal for family...")
        self.query_threat_database()

        print("[+] Calculating verdict...")
        self.calculate_verdict()

        return self.report

    def print_report(self):
      """Print formatted analysis report"""
      r = self.report

      # Header Banner
      print("\n" + "=" * 100)
      print(f" [*] FORENSIC MALWARE ANALYSIS REPORT")
      print(f" File: {self.filename}")
      print(f" Verdict: {r['verdict'].upper()} | Risk: {r['risk_level']} | Score: {min(r['score'], 100)}/100")
      print("=" * 100)

      # Executive Summary
      print(f"\n### EXECUTIVE SUMMARY")
      if r['summary']:
          for item in r['summary']:
              print(f"  - {item}")
      if r['malware_family']['family']:
          print(f"  - Family: {r['malware_family']['family']} [{r['malware_family'].get('confidence', 'unknown')}]")
      if r['malware_family']['detection_ratio']:
          print(f"  - VT Detection: {r['malware_family']['detection_ratio']}")
      if r['malware_family'].get('type'):
          print(f"  - Type: {r['malware_family']['type']}")
      if r['capabilities']:
          print(f"  - Capabilities: {', '.join(r['capabilities'][:3])}")
      if r['mitre_techniques']:
          print(f"  - MITRE: {', '.join(sorted(r['mitre_techniques'])[:5])}")

      # Malware Family Identification (detailed)
      if r['malware_family']['vt_result'].get('found'):
          vt = r['malware_family']['vt_result']
          print(f"\n### MALWARE FAMILY IDENTIFICATION (VirusTotal)")
          print(f"  Detection Ratio:  {vt.get('detection_ratio', 'N/A')}")
          print(f"  Family:           {vt.get('family', 'N/A')}")
          if r['malware_family'].get('type'):
              print(f"  Type:             {r['malware_family']['type']}")
          print(f"  Confidence:       {r['malware_family'].get('confidence', 'unknown').upper()}")
          if vt.get('tags'):
              print(f"  Tags:             {', '.join(vt['tags'][:10])}")
          if vt.get('names'):
              print(f"  Known Names:      {', '.join(vt['names'][:5])}")

          # Family Attribution breakdown
          family_names = vt.get('family_names', [])
          if family_names:
              print(f"\n  Family Attribution:")
              for fn in family_names[:5]:
                  if isinstance(fn, dict):
                      print(f"    - {fn.get('value', 'N/A')} (count: {fn.get('count', 'N/A')})")
                  else:
                      print(f"    - {fn}")

          # Sandbox verdicts
          if vt.get('sandbox_verdicts'):
              print(f"\n  Sandbox Verdicts:")
              for sv in vt['sandbox_verdicts'][:5]:
                  families = sv.get('family', [])
                  family_str = ', '.join(families) if isinstance(families, list) else families
                  print(f"    - {sv['sandbox']}: {family_str}")

          # IDS signatures
          if vt.get('crowdsourced_ids'):
              print(f"\n  IDS Signatures:")
              for ids_sig in vt['crowdsourced_ids'][:5]:
                  print(f"    - [{ids_sig.get('source', 'N/A')}] {ids_sig.get('rule', 'N/A')}")

      # File Identification
      print(f"\n### FILE IDENTIFICATION")
      print(f"  SHA-256     : {r['hashes'].get('sha256', 'N/A')}")
      print(f"  SHA-1       : {r['hashes'].get('sha1', 'N/A')}")
      print(f"  MD5         : {r['hashes'].get('md5', 'N/A')}")
      if r['hashes'].get('imphash'):
          print(f"  Imphash     : {r['hashes']['imphash']}")
      print(f"  Size        : {r['meta'].get('file_size_human', 'N/A')} ({r['meta'].get('file_size', 0)} bytes)")

      # PE Header Information
      if r['headers']:
          print(f"\n### PE HEADER INFORMATION")
          print(f"  Compile Time        : {r['headers'].get('compile_time', 'N/A')}")
          print(f"  Architecture        : {'x64 (64-bit)' if r['headers'].get('machine_type') == '64-bit' else 'x86 (32-bit)'}")
          print(f"  Entry Point         : {r['headers'].get('entry_point', 'N/A')}")
          print(f"  Image Base          : {r['headers'].get('image_base', 'N/A')}")
          subsystem_map = {1: 'NATIVE', 2: 'WINDOWS_GUI', 3: 'WINDOWS_CUI', 5: 'OS2_CUI', 7: 'POSIX_CUI'}
          subsys = r['headers'].get('subsystem', 0)
          print(f"  Subsystem           : IMAGE_SUBSYSTEM_{subsystem_map.get(subsys, 'UNKNOWN')}")
          print(f"  Checksum Valid      : {'Yes' if r['headers'].get('checksum', '0x0') != '0x0' else 'No'}")
          # Security features
          dll_chars = int(r['headers'].get('dll_characteristics', '0x0'), 16) if isinstance(r['headers'].get('dll_characteristics'), str) else r['headers'].get('dll_characteristics', 0)
          security = []
          if dll_chars & 0x0100:
              security.append('DEP')
          if dll_chars & 0x0040:
              security.append('ASLR')
          if dll_chars & 0x0400:
              security.append('SEH')
          if dll_chars & 0x4000:
              security.append('CFG')
          print(f"  Security Features   : {', '.join(security) if security else 'None'}")

      # Rich Header
      if r['rich_header']['present']:
          print(f"\n### RICH HEADER (Compiler Fingerprint)")
          print(f"  Checksum:    {r['rich_header']['checksum']}")
          if r['rich_header']['compiler_info']:
              compilers = r['rich_header']['compiler_info'].get('compilers', [])
              linkers = r['rich_header']['compiler_info'].get('linkers', [])
              if compilers:
                  print(f"  Compilers:   {', '.join(compilers[:3])}")
              if linkers:
                  print(f"  Linkers:     {', '.join(linkers[:3])}")

      # Digital Signature
      print(f"\n### DIGITAL SIGNATURE")
      if r['authenticode']['signed']:
          print(f"  Signed:      Yes")
          if r['authenticode'].get('issuer'):
              print(f"  Issuer:      {r['authenticode']['issuer'][:60]}")
          if r['authenticode'].get('warnings'):
              for w in r['authenticode']['warnings']:
                  print(f"  [!] {w}")
      else:
          print(f"  Signed:      No")

      # Detected Capabilities
      if r['capabilities']:
          print(f"\n### DETECTED CAPABILITIES")
          for cap in r['capabilities']:
              mitre = [v for k, v in MITRE_MAPPING.items() if k == cap]
              mitre_str = f" [{mitre[0]}]" if mitre else ""
              risk = 'high' if 'Injection' in cap or 'Credential' in cap else 'medium'
              print(f"  [*] {cap}{mitre_str} ({risk})")

      # MITRE ATT&CK Techniques
      if r['mitre_techniques']:
          print(f"\n### MITRE ATT&CK TECHNIQUES")
          for tech in sorted(r['mitre_techniques']):
              name = [k for k, v in MITRE_MAPPING.items() if v == tech]
              name = name[0] if name else ''
              print(f"  - {tech}: {name}")

      # Section Analysis
      if r['sections']:
          print(f"\n### SECTION ANALYSIS")
          print(f"  {'Name':<12} {'VirtAddr':<12} {'VirtSize':<10} {'RawSize':<10} {'Entropy':<8} {'Perms':<6} {'MD5'}")
          print(f"  {'-'*85}")
          for s in r['sections']:
              flags = ''
              if s['readable']:
                  flags += 'R'
              if s['writable']:
                  flags += 'W'
              if s['executable']:
                  flags += 'X'
              entropy_warn = '[!]' if s['entropy'] > 7.0 else '   '
              # Calculate section MD5 if we have the data
              section_md5 = 'N/A'
              if self.pe:
                  try:
                      for section in self.pe.sections:
                          if section.Name.decode('utf-8', errors='ignore').strip('\x00') == s['name']:
                              section_md5 = hashlib.md5(section.get_data()).hexdigest()[:16] + '..'
                              break
                  except:
                      pass
              print(f"  {s['name']:<12} {s['virtual_address']:<12} {s['virtual_size']:<10} {s['raw_size']:<10} {s['entropy']:<8.4f} {flags:<6} {section_md5} {entropy_warn}")

      # Packer Detection
      if r['packer_detection']:
          print(f"\n### PACKER/PROTECTOR DETECTION")
          for p in r['packer_detection']:
              print(f"  [+] {p['packer']}: {p['signature']}")

      # Anomalies
      if r['anomalies']:
          print(f"\n### ANOMALIES DETECTED")
          for a in r['anomalies'][:10]:
              severity_marker = {'critical': '[!!!]', 'high': '[!!]', 'medium': '[!]', 'low': '[+]'}.get(a['severity'], '[-]')
              print(f"  {severity_marker} [{a['severity'].upper()}] {a['type']}: {a['description']}")

      # Control Flow Analysis
      if r['control_flow']['shellcode_patterns']:
          print(f"\n### SHELLCODE PATTERNS")
          for p in r['control_flow']['shellcode_patterns'][:5]:
              print(f"  - {p['pattern']} @ {p['offset']}")

      if r['control_flow']['anti_disasm']:
          print(f"\n### ANTI-DISASSEMBLY TECHNIQUES")
          for a in r['control_flow']['anti_disasm'][:5]:
              print(f"  - {a['technique']} @ {a['offset']}")

      # Embedded Files
      if r['embedded_files']:
          print(f"\n### EMBEDDED FILES")
          for ef in r['embedded_files'][:10]:
              print(f"  - {ef['type']} @ {ef['offset']}")

      # Import Analysis
      if r['imports']:
          total_imports = sum(len(apis) for apis in r['imports'].values())
          suspicious_count = sum(len(apis) for apis in r['api_categories'].values())
          print(f"\n### IMPORT ANALYSIS")
          print(f"  Total: {total_imports} | Suspicious: {suspicious_count}")

          if r['api_categories']:
              print(f"\n  Suspicious API Categories:")
              for category, apis in sorted(r['api_categories'].items()):
                  print(f"    [{category}]: {', '.join(apis[:5])}")

          print(f"\n  Import Table:")
          for dll, apis in r['imports'].items():
              suspicious_in_dll = sum(1 for api in apis if api in SUSPICIOUS_APIS)
              print(f"    {dll} ({len(apis)} funcs{f', {suspicious_in_dll} suspicious' if suspicious_in_dll else ''})")
              for api in apis[:15]:
                  if api in SUSPICIOUS_APIS:
                      info = SUSPICIOUS_APIS[api]
                      print(f"      [!] {api} [{info['category']}|{info['risk']}]")
                  else:
                      print(f"         {api}")
              if len(apis) > 15:
                  print(f"         ... and {len(apis) - 15} more")

      # Strings
      print(f"\n### EXTRACTED STRINGS")
      if r['strings']['urls']:
          print(f"  URLs ({len(r['strings']['urls'])}):")
          for url in list(r['strings']['urls'])[:5]:
              print(f"    - {url[:80]}")
      if r['strings']['ips']:
          print(f"  IPs ({len(r['strings']['ips'])}):")
          for ip in list(r['strings']['ips'])[:5]:
              print(f"    - {ip}")
      if r['strings']['crypto_wallets']:
          print(f"  Crypto Wallets ({len(r['strings']['crypto_wallets'])}):")
          for w in list(r['strings']['crypto_wallets'])[:3]:
              print(f"    - {w}")
      if r['strings']['c2_indicators']:
          print(f"  C2 Indicators ({len(r['strings']['c2_indicators'])}):")
          for c in list(r['strings']['c2_indicators'])[:3]:
              print(f"    - {c[:70]}")
      if r['strings']['base64']:
          print(f"  Base64 Encoded ({len(r['strings']['base64'])}):")
          for b in list(r['strings']['base64'])[:3]:
              print(f"    - {b[:70]}")
      if r['strings']['xor_candidates']:
          print(f"  XOR Candidates ({len(r['strings']['xor_candidates'])}):")
          for x in list(r['strings']['xor_candidates'])[:3]:
              print(f"    - {x[:70]}")

      # Extracted Artifacts
      print(f"\n### EXTRACTED ARTIFACTS")
      artifact_count = 0
      if r['strings']['urls']:
          artifact_count += len(r['strings']['urls'])
      if r['strings']['ips']:
          artifact_count += len(r['strings']['ips'])
      if r['strings']['crypto_wallets']:
          artifact_count += len(r['strings']['crypto_wallets'])
      if r['embedded_files']:
          artifact_count += len(r['embedded_files'])
      if artifact_count > 0:
          print(f"  Total artifacts extracted: {artifact_count}")
          if r['strings']['urls']:
              print(f"    - URLs: {len(r['strings']['urls'])}")
          if r['strings']['ips']:
              print(f"    - IP Addresses: {len(r['strings']['ips'])}")
          if r['strings']['domains']:
              print(f"    - Domains: {len(r['strings']['domains'])}")
          if r['strings']['files']:
              print(f"    - File Paths: {len(r['strings']['files'])}")
          if r['strings']['registry']:
              print(f"    - Registry Keys: {len(r['strings']['registry'])}")
          if r['strings']['crypto_wallets']:
              print(f"    - Crypto Wallets: {len(r['strings']['crypto_wallets'])}")
          if r['embedded_files']:
              print(f"    - Embedded Files: {len(r['embedded_files'])}")
      else:
          print(f"  No significant artifacts extracted")

      # Entry Point Disassembly
      if r['disassembly']['entry_point']:
          print(f"\n### ENTRY POINT DISASSEMBLY")
          for instr in r['disassembly']['entry_point'][:20]:
              addr = instr['address']
              raw = instr.get('bytes', '').ljust(16)
              mnemonic = instr['mnemonic']
              operands = instr['operands']
              print(f"    {addr}: {raw} {mnemonic:<8} {operands}")
          if len(r['disassembly']['entry_point']) > 20:
              print(f"    ... and {len(r['disassembly']['entry_point']) - 20} more instructions")

      # Entropy Map
      print(f"\n### ENTROPY MAP")
      if r['sections']:
          map_width = 80
          map_chars = []
          total_size = sum(s['raw_size'] for s in r['sections'] if s['raw_size'] > 0)

          if total_size > 0:
              for section in r['sections']:
                  if section['raw_size'] == 0:
                      continue
                  section_width = max(1, int((section['raw_size'] / total_size) * map_width))
                  entropy = section['entropy']

                  if entropy < 1.0:
                      char = '_'  # Padding/empty
                  elif entropy < 5.0:
                      char = '-'  # Normal data
                  elif entropy < 7.0:
                      char = '='  # Code
                  else:
                      char = '#'  # Encrypted/Packed

                  map_chars.extend([char] * section_width)

              map_str = ''.join(map_chars[:map_width]).ljust(map_width, '-')
              print(f"    0%{map_str}100%")
              print(f"    Legend: (_) Padding  (-) Data  (=) Code  (#) Encrypted/Packed")

      # YARA Matches
      if r['yara_matches']:
          print(f"\n### YARA MATCHES")
          for match in r['yara_matches']:
              if 'error' not in match:
                  print(f"  - {match['rule']}")

      # Resources
      if r['resources']:
          print(f"\n### RESOURCES")
          for res in r['resources'][:10]:
              print(f"  - {res['path']} ({res['type']}, {res['size']} bytes, entropy: {res['entropy']:.2f})")

      # Final separator
      print("\n" + "=" * 100)
      print(f"Analysis completed at {r['meta']['analysis_time']}")
      print("=" * 100)


# ============================================================================
# MAIN ENTRY POINT
# ============================================================================

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python analyzer.py <file_path> [yara_rules_path]")
        print("\nEnvironment variables:")
        print("  VT_API_KEY - VirusTotal API key for family identification")
        sys.exit(1)

    filepath = sys.argv[1]
    yara_path = sys.argv[2] if len(sys.argv) > 2 else None
    vt_key = os.environ.get('VT_API_KEY')

    if not os.path.exists(filepath):
        print(f"[!] File not found: {filepath}")
        sys.exit(1)

    analyzer = MalwareScanEngine(filepath, vt_api_key=vt_key, yara_rules_path=yara_path)
    report = analyzer.analyze()
    analyzer.print_report()
