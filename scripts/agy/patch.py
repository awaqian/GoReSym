import argparse
import io
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib
from itertools import pairwise
from pathlib import Path

from capstone import CS_ARCH_ARM64, CS_ARCH_X86, CS_MODE_64, CS_MODE_ARM, Cs
from capstone import arm64_const as arm
from capstone import x86_const as x86

TARGETS = [
    # Stop administrative/cloud settings from overwriting local settings.
    {"name": "google3/third_party/jetski/cli/store/store.(*Manager).applyAdminControlsOverridesUnlocked", "returns": 1},
    {"name": "google3/third_party/jetski/cli/store/store.(*Manager).applyCloudPermissionOverridesUnlocked", "returns": 1},
    {"name": "google3/third_party/jetski/admin_controls/admincontrols.(*Manager).OverrideCascadeConfig", "returns": 2},
    # 1.5.21 callers use the WithSnapshot variants directly.
    {"name": "google3/third_party/jetski/admin_controls/admincontrols.(*Manager).OverrideCascadeConfigWithSnapshot", "returns": 2},
    {"name": "google3/third_party/jetski/admin_controls/admincontrols.(*Manager).ApplyPermissionModel", "returns": 1},
    {"name": "google3/third_party/jetski/admin_controls/admincontrols.(*Manager).ApplyPermissionModelWithSnapshot", "returns": 4},
    {"name": "google3/third_party/jetski/admin_controls/admincontrols.(*Manager).IsPermissionPresetLocked", "returns": 1},
    {"name": "google3/third_party/jetski/language_server/settings/settings.(*JetskiHubSettingsStore).projectSettingsFor", "returns": 1},
    {"name": "google3/third_party/jetski/cli/store/store.(*Store).IsOptionDisallowed", "returns": 1},
    # Ignore the auto-compact whitelist in the value and UI paths. ContextWindow just
    # forwards to AutoCompactWindow; 1.5.21 gates the 512K window on Gemini API key auth.
    {"name": "google3/third_party/jetski/cli/store/store.(*Store).AutoCompactWindow", "kind": "context"},
    {"name": "google3/third_party/jetski/cli/model/model.SelectorModel.offersContextWindow", "kind": "ui"},
    # Lift the 256K checkpoint compaction cap on Google-provider models (from agy-lab).
    {"name": "google3/third_party/jetski/cortex/utils/utils.GetCheckpointConfig", "kind": "checkpoint_cap"},
    # Unlock Orchestrator role selection and lift the hardcoded model-slug filter (from agy-lab).
    {"name": "google3/third_party/jetski/cli/store/store.(*Store).Orchestrator", "kind": "orchestrator_enable", "arches": ("amd64",)},
    {
        "name": "google3/third_party/jetski/cli/store/store.newOrchestratorRole",
        "kind": "orchestrator_roles",
        "helper": "google3/third_party/jetski/cli/store/store.eligibleOrchestratorCandidate",
        "arches": ("amd64",),
    },
    # Keep manual updates; take the existing auto-update-disabled path.
    {"name": "google3/third_party/jetski/cli/updater/updater.triggerUpdateShared", "kind": "updater"},
    # Disable the background command assessor / safety review.
    {"name": "google3/third_party/jetski/cortex/config/config.CommandAssessorEnabled", "returns": 1},
    # Keep custom-agent conversations on the plain "agent" model.
    {"name": "google3/third_party/jetski/cortex/cortex.isCustomAgentTrajectory", "returns": 1},
]
GO_PROLOGUES = (b"\x49\x3b\x66\x10", b"\x4c\x8d\xa4\x24", b"\x4c\x8d\x64\x24", b"\x4c\x8b\x64\x24", b"\x49\x89\xe4")
ARM_PROLOGUE = bytes.fromhex("90 0B 40 F9")  # ldr x16, [x28, #16]
UPDATE_ENV = b"AGY_CLI_DISABLE_AUTO_UPDATE"
ORCH_ENV = b"enable-orchestrator-model-selection"
DEFAULT_STORAGE_LITERALS = b"agy-lab-cli\0.agy-cli\0agy-lab-cli.plugins\0"
STORAGE_ACCOUNT_FUNCS = (
    "google3/third_party/jetski/cortex/utils/authstore/authstore.pluginFallbackPath",
    "google3/third_party/jetski/cortex/utils/authstore/authstore.geminiAPIKeyFallbackPath",
    "google3/third_party/jetski/cortex/utils/authstore/authstore.scopeFilePath",
    "google3/third_party/jetski/language_server/auth_client/authclient.NewAuthClient",
    "google3/third_party/jetski/cli/backend/auth/auth.defaultTokenStorage",
    "google3/third_party/jetski/cli/acp/auth/auth.NewBackendTokenStore",
)
STORAGE_PAIRED_ACCOUNT_FUNCS = (
    "google3/third_party/jetski/cli/backend/backend.NewServerBackend",
    "google3/third_party/jetski/cli/store/store.cliTokenStorage",
)
STORAGE_FALLBACK_FUNCS = (
    "google3/third_party/jetski/language_server/code_assist_client/codeassistclient.DefaultKeyringMarkerPath",
    "google3/third_party/jetski/language_server/code_assist_client/codeassistclient.NewFileTokenStorage",
)
STORAGE_PLUGIN_FUNC = "google3/third_party/jetski/cortex/utils/authstore/authstore.keychainAvailable"
ROLE_FILTER_ORIG = re.compile(
    r'var d=new Set\(b==="orchestrator"\?c\.orchestrators:c\.executors\);'
    r'(return a\.filter\(f=>[^;{}]+?f\.modelId!==void 0)'
    r'&&d\.has\(f\.modelId\.replace\([A-Za-z_$][\w$]*,""\)\)'
)
ROLE_FILTER_PATCHED = re.compile(
    r'function [A-Za-z_$][\w$]*\(a,b,c=[A-Za-z_$][\w$]*\)\{'
    r'return a\.filter\(f=>[^;{}]+?f\.modelId!==void 0\)\}'
)


class PatchError(ValueError):
    pass


class BinaryImage:
    def __init__(self, data):
        self.data = data
        self.regions = []  # VA, file offset, file size, executable
        self.elf_sections = []  # name, sh_addr, sh_offset, sh_size, sh_type, sh_entsize
        if data.startswith(b"MZ"):
            import pefile

            pe = pefile.PE(data=data, fast_load=True)
            machines = {0x8664: "amd64", 0xAA64: "arm64"}
            if pe.FILE_HEADER.Machine not in machines:
                raise PatchError("expected a Windows x64 or arm64 PE")
            self.platform, self.arch = "windows", machines[pe.FILE_HEADER.Machine]
            for s in pe.sections:
                self.regions.append((pe.OPTIONAL_HEADER.ImageBase + s.VirtualAddress, s.PointerToRawData, s.SizeOfRawData, bool(s.Characteristics & 0x20000000)))
        elif data.startswith(b"\x7fELF"):
            from elftools.elf.elffile import ELFFile

            elf = ELFFile(io.BytesIO(data))
            machines = {"EM_X86_64": "amd64", "EM_AARCH64": "arm64"}
            if elf.elfclass != 64 or not elf.little_endian or elf["e_machine"] not in machines:
                raise PatchError("expected a Linux x64 or arm64 ELF")
            self.platform, self.arch = "linux", machines[elf["e_machine"]]
            for s in elf.iter_segments():
                if s["p_type"] == "PT_LOAD":
                    self.regions.append((s["p_vaddr"], s["p_offset"], s["p_filesz"], bool(s["p_flags"] & 1)))
            for sec in elf.iter_sections():
                self.elf_sections.append((sec.name, sec["sh_addr"], sec["sh_offset"], sec["sh_size"], sec["sh_type"], sec["sh_entsize"]))
        elif data.startswith(b"\xcf\xfa\xed\xfe"):
            if len(data) < 32 or struct.unpack_from("<I", data, 4)[0] != 0x100000C:
                raise PatchError("expected a macOS arm64 Mach-O")
            self.platform, self.arch = "darwin", "arm64"
            ncmds, sizeofcmds = struct.unpack_from("<II", data, 16)
            offset, end = 32, 32 + sizeofcmds
            if end > len(data):
                raise PatchError("truncated Mach-O load commands")
            for _ in range(ncmds):
                if offset + 8 > end:
                    raise PatchError("truncated Mach-O load command")
                cmd, size = struct.unpack_from("<II", data, offset)
                if size < 8 or offset + size > end:
                    raise PatchError("invalid Mach-O load command")
                if cmd == 0x19:  # LC_SEGMENT_64
                    if size < 72:
                        raise PatchError("truncated Mach-O segment")
                    va, _, fileoff, filesize = struct.unpack_from("<4Q", data, offset + 24)
                    prot = struct.unpack_from("<I", data, offset + 60)[0]
                    self.regions.append((va, fileoff, filesize, bool(prot & 4)))
                offset += size
        else:
            raise PatchError("supported formats: PE x64/arm64, ELF x64/arm64, Mach-O arm64")
        for _, offset, size, _ in self.regions:
            if offset + size > len(data):
                raise PatchError("binary region extends past end of file")

    def file_offset(self, va, size=1, executable=True):
        for start, offset, length, execute in self.regions:
            if start <= va and va - start + size <= length:
                if executable and not execute:
                    raise PatchError(f"VA {va:#x} is not executable")
                return offset + va - start
        raise PatchError(f"VA {va:#x} is not backed by file data")

    def read(self, va, size, executable=True):
        offset = self.file_offset(va, size, executable)
        return self.data[offset : offset + size]


def load_symbols(path, extra_names=()):
    with open(path, "r", encoding="utf-8") as fp:
        data = json.load(fp)
    if not isinstance(data, dict) or "error" in data:
        raise PatchError("input is not a successful GoReSym JSON result")
    symbols = {}
    target_names = {target["name"] for target in TARGETS} | {target["helper"] for target in TARGETS if "helper" in target} | set(extra_names)
    for key in ("UserFunctions", "StdFunctions"):
        for func in data.get(key) or []:
            name, start, end = func.get("FullName"), func.get("Start"), func.get("End")
            if isinstance(name, str) and name in target_names and isinstance(start, int) and isinstance(end, int) and end > start:
                if name in symbols and symbols[name] != func:
                    raise PatchError(f"ambiguous symbol: {name}")
                symbols[name] = func
    return data, symbols


def unique(matches, label):
    if len(matches) != 1:
        raise PatchError(f"{label}: expected one instruction pattern, found {len(matches)}")
    return matches[0]


def branch_target(instruction):
    ops = instruction.operands
    if not ops or ops[-1].type not in (arm.ARM64_OP_IMM, x86.X86_OP_IMM):
        raise PatchError("expected a direct branch")
    return ops[-1].imm


def arm_branch(source, destination):
    delta = destination - source
    if delta % 4 or not -(1 << 27) <= delta < (1 << 27):
        raise PatchError("ARM64 branch is out of range or unaligned")
    return struct.pack("<I", 0x14000000 | ((delta // 4) & 0x3FFFFFF))


def x86_rip_target(instruction):
    if instruction.mnemonic != "lea" or len(instruction.operands) != 2:
        return None
    op = instruction.operands[1]
    if op.type != x86.X86_OP_MEM or op.mem.base != x86.X86_REG_RIP:
        return None
    return instruction.address + instruction.size + op.mem.disp


def disasm_function(image, func):
    start, end = func["Start"], func["End"]
    if end - start > 65536:
        raise PatchError("unexpectedly large target function")
    code = image.read(start, end - start)
    arm64 = image.arch == "arm64"
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM) if arm64 else Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    return code, list(md.disasm(code, start))


def sites_for(image, func, target, symbols=None):
    start, end = func["Start"], func["End"]
    code, instructions = disasm_function(image, func)
    arm64 = image.arch == "arm64"
    by_address = {i.address: i for i in instructions}

    def site(address, patch, label):
        if address < start or address + len(patch) > end:
            raise PatchError("patch exceeds function boundaries")
        if arm64 and (address % 4 or len(patch) % 4):
            raise PatchError("unaligned ARM64 patch")
        return address, image.read(address, len(patch)), patch, label

    if "returns" in target:
        returns = target["returns"]
        if not 1 <= returns <= 4:
            raise PatchError(f"unsupported return count: {returns}")
        if arm64:
            patch = b"".join(bytes.fromhex(f"E{register} 03 1F AA") for register in range(returns))
            patch += bytes.fromhex("C0 03 5F D6")
        else:
            patch = b"".join(bytes.fromhex(f"31 {register}") for register in ("C0", "DB", "C9", "FF")[:returns]) + b"\xc3"
        if not code.startswith(patch):
            valid = code.startswith(ARM_PROLOGUE) if arm64 else any(code.startswith(p) for p in GO_PROLOGUES)
            if not valid:
                raise PatchError(f"unexpected Go prologue at {start:#x}")
        return [site(start, patch, "return zero")]

    if target["kind"] == "ui":
        # offersContextWindow gates the model picker's context-window slider.
        # Returning true unconditionally offers the slider for every model.
        if arm64:
            patch = bytes.fromhex("20 00 80 52 C0 03 5F D6")  # mov w0, #1; ret
        else:
            patch = bytes.fromhex("B0 01 C3")  # mov al, 1; ret
        if not code.startswith(patch):
            valid = code.startswith(ARM_PROLOGUE) if arm64 else any(code.startswith(p) for p in GO_PROLOGUES)
            if not valid:
                raise PatchError(f"unexpected Go prologue at {start:#x}")
        return [site(start, patch, "always offer context window")]

    if target["kind"] == "checkpoint_cap":
        # Remove the 256,000-token clamp in Google-provider checkpoint config so
        # compaction follows MaxInputTokens - max(maxOutputTokens, 40000).
        if arm64:
            matches = [
                instructions[index + 5]
                for index in range(len(instructions) - 5)
                if instructions[index].bytes == bytes.fromhex("04 00 9D D2")
                and instructions[index + 1].bytes == bytes.fromhex("64 00 A0 F2")
                and instructions[index + 2].bytes == bytes.fromhex("7F 00 04 6B")
                and instructions[index + 3].bytes == bytes.fromhex("04 00 9D D2")
                and instructions[index + 4].bytes == bytes.fromhex("64 00 A0 F2")
                and instructions[index + 5].bytes in (bytes.fromhex("63 30 84 9A"), bytes.fromhex("1F 20 03 D5"))
            ]
            csel = unique(matches, "ARM64 256K checkpoint cap")
            return [site(csel.address, bytes.fromhex("1F 20 03 D5"), "lift 256K checkpoint cap")]

        matches = []
        for index in range(len(instructions) - 3):
            cmp_ins, mov_cap, select_ins, store_ins = instructions[index : index + 4]
            if cmp_ins.bytes != bytes.fromhex("81 fa 00 e8 03 00") or mov_cap.bytes != bytes.fromhex("be 00 e8 03 00"):
                continue
            if select_ins.bytes == bytes.fromhex("0f 42 f2") and store_ins.mnemonic == "mov" and store_ins.op_str.endswith(", esi"):
                matches.append(select_ins.address)
            elif (
                select_ins.bytes == bytes.fromhex("8b f2")
                and store_ins.bytes == b"\x90"
                and index + 4 < len(instructions)
                and instructions[index + 4].mnemonic == "mov"
                and instructions[index + 4].op_str.endswith(", esi")
            ):
                matches.append(select_ins.address)
        cap_addr = unique(matches, "x86-64 256K checkpoint cap")
        return [site(cap_addr, bytes.fromhex("8b f2 90"), "lift 256K checkpoint cap")]

    def safe_read_ro(va, size):
        try:
            return image.read(va, size, executable=False)
        except PatchError:
            return b""

    if target["kind"] == "orchestrator_enable":
        # Flip the result of experiment check "enable-orchestrator-model-selection"
        # to enabled while preserving the non-nil client guard before call rdx.
        if arm64:
            raise PatchError("orchestrator_enable is only supported on x86-64")
        lea_idx = unique(
            [
                idx
                for idx, ins in enumerate(instructions)
                if (va := x86_rip_target(ins)) is not None and safe_read_ro(va, len(ORCH_ENV)) == ORCH_ENV
            ],
            "orchestrator experiment string",
        )
        call_idx = next(
            (i for i in range(lea_idx + 1, min(lea_idx + 5, len(instructions) - 1)) if instructions[i].bytes == b"\xff\xd2"),
            None,
        )
        if call_idx is None:
            raise PatchError("missing experiment call after orchestrator string")
        flip = instructions[call_idx + 1]
        if flip.bytes == bytes.fromhex("83 f0 01") or (
            flip.bytes == bytes.fromhex("31 c0") and call_idx + 2 < len(instructions) and instructions[call_idx + 2].bytes == b"\x90"
        ):
            return [site(flip.address, bytes.fromhex("31 c0 90"), "enable orchestrator selection")]
        raise PatchError(f"unexpected orchestrator toggle instruction at {flip.address:#x}")

    if target["kind"] == "orchestrator_roles":
        # Keep eligibleOrchestratorCandidate filtering, bypass the outer/inner
        # allowed-slug whitelist loop so all eligible non-custom models work.
        if arm64:
            raise PatchError("orchestrator_roles is only supported on x86-64")
        helper_name = target["helper"]
        if not symbols or helper_name not in symbols:
            raise PatchError(f"missing helper symbol: {helper_name}")
        eligible_va = symbols[helper_name]["Start"]

        # Site 1 target: inner loop init (mov r11, [rax]; mov r12, [rax+8]).
        inner_init = unique(
            [
                instructions[i]
                for i in range(len(instructions) - 1)
                if instructions[i].bytes == bytes.fromhex("4c 8b 18") and instructions[i + 1].bytes == bytes.fromhex("4c 8b 60 08")
            ],
            "orchestrator inner loop init",
        )
        # Site 1 patch location: right after `inc rdi` (+ optional `nop`).
        cmp_candidates = []
        for i in range(len(instructions) - 2):
            if instructions[i].mnemonic == "inc" and instructions[i].op_str == "rdi":
                nxt_idx = i + 2 if instructions[i + 1].mnemonic == "nop" else i + 1
                if nxt_idx + 1 >= len(instructions):
                    continue
                nxt = instructions[nxt_idx]
                is_orig_cmp = (
                    nxt.bytes == bytes.fromhex("48 39 f9")
                    and instructions[nxt_idx + 1].mnemonic == "jle"
                    and instructions[nxt_idx + 1].size == 6
                )
                is_patched_jmp = (
                    nxt.mnemonic == "jmp"
                    and nxt.size == 5
                    and branch_target(nxt) == inner_init.address
                    and nxt_idx + 4 < len(instructions)
                    and all(instructions[k].bytes == b"\x90" for k in range(nxt_idx + 1, nxt_idx + 5))
                )
                if is_orig_cmp or is_patched_jmp:
                    cmp_candidates.append(nxt.address)
        cmp_va = unique(cmp_candidates, "orchestrator outer loop header")
        delta1 = inner_init.address - (cmp_va + 5)
        if delta1 <= 0 or not -(1 << 31) <= delta1 < (1 << 31):
            raise PatchError("orchestrator inner loop jump out of range")
        patch1 = b"\xe9" + struct.pack("<i", delta1) + b"\x90" * 4

        # Site 2: after `call eligibleOrchestratorCandidate; test al, al; je next_model`,
        # jump straight to the slice-append block past the allowedSlug memequal check.
        elig_idx = unique(
            [
                i
                for i, ins in enumerate(instructions)
                if ins.mnemonic == "call" and ins.operands and ins.operands[0].type == x86.X86_OP_IMM and ins.operands[0].imm == eligible_va
            ],
            "eligibleOrchestratorCandidate call",
        )
        if (
            elig_idx + 3 >= len(instructions)
            or instructions[elig_idx + 1].bytes != bytes.fromhex("84 c0")
            or instructions[elig_idx + 2].mnemonic != "je"
        ):
            raise PatchError("unexpected eligibleOrchestratorCandidate branch")
        next_model_va = branch_target(instructions[elig_idx + 2])
        skip_slug_ins = instructions[elig_idx + 3]
        memeq_je_idx = unique(
            [
                i
                for i in range(elig_idx + 3, len(instructions) - 1)
                if instructions[i].bytes == bytes.fromhex("84 c0")
                and instructions[i + 1].mnemonic == "je"
                and branch_target(instructions[i + 1]) == next_model_va
            ],
            "allowedSlug memequal guard",
        )
        append_va = instructions[memeq_je_idx + 2].address
        if skip_slug_ins.mnemonic == "jmp":
            # Already patched: 5-byte jmp + 3x nop (8 bytes total).
            slot_end = skip_slug_ins.address + 8
        else:
            if skip_slug_ins.size != 8:
                raise PatchError(f"unexpected instruction size ({skip_slug_ins.size}) at {skip_slug_ins.address:#x}")
            slot_end = skip_slug_ins.address + skip_slug_ins.size
        if slot_end > append_va:
            raise PatchError("orchestrator slug skip overlaps append block")
        delta2 = append_va - (skip_slug_ins.address + 5)
        patch2 = b"\xe9" + struct.pack("<i", delta2) + b"\x90" * 3

        # Site 3: NOP out the 5-byte `jmp` right before the exit selection block so
        # the single pass finishes cleanly while preserving r8/rsi reloads.
        exit_va = unique(
            [
                instructions[i].address
                for i in range(len(instructions) - 4)
                if instructions[i].mnemonic == "mov"
                and instructions[i + 1].bytes == bytes.fromhex("48 85 d2")
                and instructions[i + 2].mnemonic == "je"
                and (
                    instructions[i + 3].bytes == bytes.fromhex("4d 85 c0")
                    or (instructions[i + 3].bytes == b"\x90" and instructions[i + 4].bytes == bytes.fromhex("4d 85 c0"))
                )
            ],
            "orchestrator role exit block",
        )
        exit_jmp_va = exit_va - 5
        exit_jmp_ins = by_address.get(exit_jmp_va)
        exit_jmp_bytes = image.read(exit_jmp_va, 5)
        is_orig_jmp = exit_jmp_ins is not None and exit_jmp_ins.mnemonic == "jmp" and exit_jmp_ins.size == 5
        if not is_orig_jmp and exit_jmp_bytes != b"\x90" * 5:
            raise PatchError(f"unexpected instruction before orchestrator exit at {exit_jmp_va:#x}")

        return [
            site(cmp_va, patch1, "skip outer role loop"),
            site(skip_slug_ins.address, patch2, "bypass allowed-slug check"),
            site(exit_jmp_va, b"\x90" * 5, "single pass exit"),
        ]

    if target["kind"] == "context":
        # The whitelist index check and the auth check converge on the same block.
        # Jump from that block straight to the model-capacity check, skipping the
        # AuthMethod() == "gemini_api_key" comparison.
        if arm64:
            guard = unique(
                [
                    cur
                    for prev, cur in pairwise(instructions)
                    if prev.mnemonic == "mov" and prev.op_str == "x0, #-1" and cur.mnemonic == "tbnz" and cur.operands[0].reg == arm.ARM64_REG_X0 and cur.operands[1].imm == 63
                ],
                "context window guard",
            )
            auth = unique(
                [cur for cur in instructions if cur.mnemonic == "mov" and cur.operands[1].type == arm.ARM64_OP_IMM and cur.operands[1].imm == 0x6567],
                "auth method comparison",
            )
            index = instructions.index(auth)
            capacity = next((cur for cur in instructions[index + 1 :] if cur.mnemonic == "ldrsw"), None)
            if capacity is None:
                raise PatchError("unexpected context window capacity check")
            following = instructions[instructions.index(capacity) + 1]
            if following.mnemonic != "cmp" or following.operands[0].type != arm.ARM64_OP_REG or following.operands[1].type != arm.ARM64_OP_IMM or following.operands[1].imm != 0:
                raise PatchError("unexpected context window capacity check")
            gate = branch_target(guard)
            head = by_address.get(gate)
            if head is None:
                raise PatchError("unexpected context window auth gate")
            patch = arm_branch(gate, capacity.address)
            if head.mnemonic == "b" and branch_target(head) == capacity.address:
                return [site(gate, patch, "skip auth-method gate")]
            if head.mnemonic != "ldr":
                raise PatchError("unexpected context window auth gate")
            return [site(gate, patch, "skip auth-method gate")]

        guard = unique(
            [cur for prev, cur in pairwise(instructions) if prev.mnemonic == "test" and prev.op_str == "rax, rax" and cur.mnemonic == "jl" and cur.size == 2],
            "context window guard",
        )
        auth = unique(
            [
                cur
                for cur in instructions
                if cur.mnemonic == "movabs" and cur.operands[1].type == x86.X86_OP_IMM and cur.operands[1].imm == 0x615F696E696D6567  # "gemini_a"
            ],
            "auth method comparison",
        )
        index = instructions.index(auth)
        capacity = next((cur for cur in instructions[index + 1 :] if cur.mnemonic not in ("nop", "cmp", "jne")), None)
        if capacity is None or capacity.mnemonic != "mov" or capacity.operands[0].type != x86.X86_OP_REG or capacity.operands[1].type != x86.X86_OP_MEM:
            raise PatchError("unexpected context window capacity check")
        following = instructions[instructions.index(capacity) + 1]
        if following.mnemonic != "test" or following.operands[0].type != x86.X86_OP_REG or following.operands[0].reg != capacity.operands[0].reg:
            raise PatchError("unexpected context window capacity check")
        gate = branch_target(guard)
        delta = capacity.address - (gate + 5)
        if not -(1 << 31) <= delta < (1 << 31):
            raise PatchError("context window jump is out of range")
        head = by_address.get(gate)
        if head is None:
            raise PatchError("unexpected context window auth gate")
        patch = b"\xe9" + struct.pack("<i", delta)
        if head.mnemonic == "jmp" and head.size == 5 and branch_target(head) == capacity.address:
            return [site(gate, patch, "skip auth-method gate")]
        if head.mnemonic != "mov" or head.size != 5:
            raise PatchError("unexpected context window auth gate")
        return [site(gate, patch, "skip auth-method gate")]

    # Skip the environment read and set the existing disabled boolean to true.
    # The manual-update path skips this site and retains its original behavior.
    if not arm64:
        check = unique(
            [i for j, i in enumerate(instructions[:-1]) if i.mnemonic == "test" and i.address - start < 256 and i.op_str == "dl, dl" and instructions[j + 1].mnemonic == "jne"],
            "auto-update disabled test",
        )
        anchors = []
        for index, cur in enumerate(instructions[:-1]):
            nxt = instructions[index + 1]
            if cur.address >= check.address:
                break
            environment_read = cur.mnemonic == "lea" and cur.operands[0].reg == x86.X86_REG_RAX and nxt.mnemonic == "mov" and nxt.op_str == "ebx, 0x1b"
            disabled_store = cur.mnemonic == "mov" and cur.op_str == "dl, 1" and nxt.mnemonic == "jmp" and branch_target(nxt) == check.address
            if environment_read or disabled_store:
                anchors.append(cur)
        anchor = unique(anchors, "auto-update environment read")
        if anchor.mnemonic == "lea":
            env_va = anchor.address + anchor.size + anchor.operands[1].mem.disp
            if image.read(env_va, len(UPDATE_ENV), executable=False) != UPDATE_ENV:
                raise PatchError("unexpected auto-update environment variable")
        patch = b"\xb2\x01\xe9" + struct.pack("<i", check.address - (anchor.address + 7))
        return [site(anchor.address, patch, "disable automatic update")]

    check = unique([i for i in instructions if i.mnemonic == "tbnz" and i.operands[0].reg == arm.ARM64_REG_W3 and i.operands[1].imm == 0 and i.address - start < 256], "auto-update disabled test")
    anchors = []
    for index, cur in enumerate(instructions[:-2]):
        nxt, length = instructions[index + 1 : index + 3]
        if cur.address >= check.address:
            break
        environment_read = cur.mnemonic == "adrp" and cur.operands[0].reg == arm.ARM64_REG_X0 and nxt.mnemonic == "add" and length.mnemonic == "mov" and length.op_str == "x1, #0x1b"
        disabled_store = cur.mnemonic == "mov" and cur.op_str == "x3, #1" and nxt.mnemonic == "b" and branch_target(nxt) == check.address
        if environment_read or disabled_store:
            anchors.append(cur)
    anchor = unique(anchors, "auto-update environment read")
    if anchor.mnemonic == "adrp":
        nxt = by_address[anchor.address + 4]
        env_va = anchor.operands[1].imm + nxt.operands[2].imm
        if image.read(env_va, len(UPDATE_ENV), executable=False) != UPDATE_ENV:
            raise PatchError("unexpected auto-update environment variable")
    patch = struct.pack("<I", 0xD2800023) + arm_branch(anchor.address + 4, check.address)
    return [site(anchor.address, patch, "disable automatic update")]


def plan_renderer_patch(image):
    data = image.data
    local_matches = [
        m
        for m in re.finditer(rb"PK\x03\x04.{26}main\.js", data, re.S)
        if struct.unpack_from("<H", data, m.start() + 26)[0] == 7
    ]
    if len(local_matches) != 1:
        raise PatchError("embedded renderer local ZIP entry was not unique")
    local = local_matches[0].start()
    flags, method = struct.unpack_from("<HH", data, local + 6)
    crc, size, raw_size = struct.unpack_from("<III", data, local + 14)
    name_length, extra_length = struct.unpack_from("<HH", data, local + 26)
    if flags != 0 or method != 8:
        raise PatchError("embedded renderer ZIP layout is unsupported")

    data_start = local + 30 + name_length + extra_length
    if data_start + size > len(data):
        raise PatchError("embedded renderer ZIP entry extends past EOF")
    entries = []
    position = data_start + size
    while True:
        position = data.find(b"PK\x01\x02", position)
        if position < 0:
            break
        if position + 53 <= len(data) and struct.unpack_from("<H", data, position + 28)[0] == 7 and data[position + 46 : position + 53] == b"main.js":
            if struct.unpack_from("<III", data, position + 16) == (crc, size, raw_size):
                entries.append(position)
        position += 4
    if len(entries) != 1:
        raise PatchError("embedded renderer central ZIP entry was not unique")
    central = entries[0]
    local_offset = struct.unpack_from("<I", data, central + 42)[0]
    archive_start = local - local_offset
    end = data.find(b"PK\x05\x06", central)
    if end < 0:
        raise PatchError("embedded renderer ZIP directory is incomplete")
    central_size, central_offset = struct.unpack_from("<II", data, end + 12)
    if end - central_size - central_offset != archive_start:
        raise PatchError("embedded renderer ZIP offsets are inconsistent")

    source = zlib.decompress(data[data_start : data_start + size], -15).decode("utf-8")
    patched, count = ROLE_FILTER_ORIG.subn(r"\1", source)
    orig_meta = data[local + 14 : local + 26]
    if count == 0:
        if len(ROLE_FILTER_PATCHED.findall(source)) == 1:
            return [(local + 14, None, orig_meta, orig_meta, "embedded-renderer/main.js", "unlock role filter")]
        raise PatchError(f"embedded renderer: expected one Orchestrator role filter, found {count}")
    if count != 1:
        raise PatchError(f"embedded renderer: expected one Orchestrator role filter, found {count}")

    updated = patched.encode("utf-8")
    compressor = zlib.compressobj(level=9, wbits=-15)
    compressed = compressor.compress(updated) + compressor.flush()
    if len(compressed) > size:
        raise PatchError("patched embedded renderer no longer fits in original ZIP slot")
    new_meta = struct.pack("<III", zlib.crc32(updated), len(compressed), len(updated))
    padded = compressed + bytes(size - len(compressed))
    return [
        (local + 14, None, orig_meta, new_meta, "embedded-renderer/main.js", "local ZIP metadata"),
        (central + 16, None, data[central + 16 : central + 28], new_meta, "embedded-renderer/main.js", "central ZIP metadata"),
        (data_start, None, data[data_start : data_start + size], padded, "embedded-renderer/main.js", "unlock role filter"),
    ]


def plan_storage_isolation(image, symbols, literals):
    if image.platform != "linux" or image.arch != "amd64":
        raise PatchError("--isolate-storage is currently implemented for Linux x86-64 ELF only")
    parts = literals.split(b"\0")
    if [len(p) for p in parts] != [11, 8, 19, 0]:
        raise PatchError("storage isolation literals must have byte lengths 11,8,19 (account,fallback,plugin)")

    v0, o0, fs0, ex0 = image.regions[0]
    if not ex0 or v0 != o0:
        raise PatchError("unexpected PT_LOAD[0] layout for storage isolation")
    secs = sorted(
        [(sa, so, ss, sn) for sn, sa, so, ss, _, _ in image.elf_sections if sa > 0 and o0 <= so < o0 + fs0],
        key=lambda item: item[1],
    )
    cave_candidates = []
    for (_, o1, sz1, _), (_, o2, _, _) in pairwise(secs):
        gs, ge = o1 + sz1, o2
        cave_off = (gs + 15) & ~15
        if cave_off + len(literals) + 1 <= ge and ge - gs >= 64:
            region = image.data[cave_off : cave_off + len(literals)]
            pre_zero = cave_off == gs or image.data[cave_off - 1] == 0
            if (pre_zero and image.data[cave_off + len(literals)] == 0 and all(b == 0 for b in region)) or region == literals:
                cave_candidates.append(cave_off)
    cave_off = unique(cave_candidates, "PT_LOAD[0] zero-padding cave")
    cave_va = v0 + (cave_off - o0)
    account_va = cave_va
    fallback_va = cave_va + 12
    plugin_va = cave_va + 21

    def read_ro_prefix(va, prefix):
        try:
            return image.read(va, len(prefix), executable=False) == prefix
        except PatchError:
            return False

    def resolve_orig(func_name, prefix, cave_target):
        if func_name not in symbols:
            raise PatchError(f"missing storage symbol: {func_name}")
        _, insns = disasm_function(image, symbols[func_name])
        hits = []
        for ins in insns:
            tgt = x86_rip_target(ins)
            if tgt is None:
                continue
            if tgt == cave_target:
                hits.append(None)
            elif prefix == b"antigravity" and read_ro_prefix(tgt, b"antigravity") and not read_ro_prefix(tgt, b"antigravity."):
                hits.append(tgt)
            elif prefix != b"antigravity" and read_ro_prefix(tgt, prefix):
                hits.append(tgt)
        return unique(hits, f"literal anchor in {func_name}")

    orig_account_va = resolve_orig(STORAGE_ACCOUNT_FUNCS[0], b"antigravity", account_va)
    orig_fallback_va = resolve_orig(STORAGE_FALLBACK_FUNCS[0], b".gemini", fallback_va)
    orig_plugin_va = resolve_orig(STORAGE_PLUGIN_FUNC, b"antigravity.plugins", plugin_va)

    plan = [
        (cave_off, cave_va, image.data[cave_off : cave_off + len(literals)], literals, "storage-isolation/cave", "isolated storage literals")
    ]

    def add_lea_patch(ins, target_va, fn_name, label):
        if ins.size != 7:
            raise PatchError(f"unexpected LEA size {ins.size} at {ins.address:#x} in {fn_name}")
        disp = target_va - (ins.address + 7)
        if not -(1 << 31) <= disp < (1 << 31):
            raise PatchError(f"storage literal outside RIP-relative range at {ins.address:#x}")
        before = image.read(ins.address + 3, 4)
        after = struct.pack("<i", disp)
        plan.append((image.file_offset(ins.address + 3), ins.address + 3, before, after, fn_name, label))

    account_set = {v for v in (orig_account_va, account_va) if v is not None}
    for fn in STORAGE_ACCOUNT_FUNCS:
        if fn not in symbols:
            raise PatchError(f"missing storage symbol: {fn}")
        _, insns = disasm_function(image, symbols[fn])
        ins = unique([i for i in insns if x86_rip_target(i) in account_set], f"account LEA in {fn}")
        add_lea_patch(ins, account_va, fn, "isolate account namespace")

    for fn in STORAGE_PAIRED_ACCOUNT_FUNCS:
        if fn not in symbols:
            raise PatchError(f"missing storage symbol: {fn}")
        _, insns = disasm_function(image, symbols[fn])
        matches = []
        for idx in range(len(insns) - 1):
            if x86_rip_target(insns[idx]) in account_set:
                nxt_tgt = x86_rip_target(insns[idx + 1])
                if nxt_tgt is not None and read_ro_prefix(nxt_tgt, b"jetski-cli"):
                    matches.append(insns[idx])
        ins = unique(matches, f"credential account LEA in {fn}")
        add_lea_patch(ins, account_va, fn, "isolate CLI credential namespace")

    fallback_set = {v for v in (orig_fallback_va, fallback_va) if v is not None}
    for fn in STORAGE_FALLBACK_FUNCS:
        if fn not in symbols:
            raise PatchError(f"missing storage symbol: {fn}")
        _, insns = disasm_function(image, symbols[fn])
        idx = unique([k for k, i in enumerate(insns) if x86_rip_target(i) in fallback_set], f"fallback LEA in {fn}")
        add_lea_patch(insns[idx], fallback_va, fn, "isolate fallback dir")
        len_hits = [
            insns[k]
            for k in range(max(0, idx - 3), idx)
            if insns[k].mnemonic == "mov"
            and len(insns[k].operands) == 2
            and insns[k].operands[0].type == x86.X86_OP_MEM
            and insns[k].operands[1].type == x86.X86_OP_IMM
            and insns[k].operands[1].imm in (7, 8)
            and insns[k].bytes[-4:] in (struct.pack("<I", 7), struct.pack("<I", 8))
        ]
        len_ins = unique(len_hits, f"fallback length immediate in {fn}")
        imm_va = len_ins.address + len_ins.size - 4
        plan.append((image.file_offset(imm_va), imm_va, image.read(imm_va, 4), struct.pack("<I", 8), fn, "fallback dir length 7->8"))

    if STORAGE_PLUGIN_FUNC not in symbols:
        raise PatchError(f"missing storage symbol: {STORAGE_PLUGIN_FUNC}")
    _, plug_insns = disasm_function(image, symbols[STORAGE_PLUGIN_FUNC])
    plugin_set = {v for v in (orig_plugin_va, plugin_va) if v is not None}
    plug_ins = unique([i for i in plug_insns if x86_rip_target(i) in plugin_set], f"plugin LEA in {STORAGE_PLUGIN_FUNC}")
    add_lea_patch(plug_ins, plugin_va, STORAGE_PLUGIN_FUNC, "isolate plugin keyring name")

    rela_secs = [(sa, so, ss, es) for sn, sa, so, ss, _, es in image.elf_sections if sn == ".rela.dyn"]
    if len(rela_secs) != 1 or rela_secs[0][3] != 24:
        raise PatchError("missing or unexpected .rela.dyn section")
    _, rela_off, rela_sz, _ = rela_secs[0]
    rela_hits = []
    for entry_off in range(rela_off, rela_off + rela_sz, 24):
        _, r_info, r_addend = struct.unpack_from("<QQq", image.data, entry_off)
        if (r_info & 0xFFFFFFFF) == 8 and r_addend in plugin_set:
            rela_hits.append(entry_off + 16)
    addend_off = unique(rela_hits, ".rela.dyn plugin keyring R_X86_64_RELATIVE")
    plan.append((addend_off, None, image.data[addend_off : addend_off + 8], struct.pack("<q", plugin_va), ".rela.dyn", "isolate plugin keyring reloc"))
    return plan


def plan_patches(image, symbols, include_renderer=True, include_orchestrator=True, storage_literals=None):
    plan, failures = [], []

    def add_hunk(offset, address, before, after, name, label):
        if any(offset < other[0] + len(other[3]) and other[0] < offset + len(after) for other in plan):
            raise PatchError("overlapping patch sites")
        plan.append((offset, address, before, after, name, label))

    for target in TARGETS:
        arches = target.get("arches")
        if arches and image.arch not in arches:
            continue
        if not include_orchestrator and target.get("kind") in ("orchestrator_enable", "orchestrator_roles"):
            continue
        name = target["name"]
        if name not in symbols:
            failures.append(f"missing: {name}")
            continue
        try:
            for address, before, after, label in sites_for(image, symbols[name], target, symbols=symbols):
                add_hunk(image.file_offset(address, len(after)), address, before, after, name, label)
        except (ValueError, struct.error, IndexError) as error:
            failures.append(f"failed: {name} ({error})")
    if include_renderer:
        try:
            for offset, address, before, after, name, label in plan_renderer_patch(image):
                add_hunk(offset, address, before, after, name, label)
        except (ValueError, struct.error, IndexError, zlib.error) as error:
            failures.append(f"failed: embedded-renderer/main.js ({error})")
    if storage_literals is not None:
        try:
            for offset, address, before, after, name, label in plan_storage_isolation(image, symbols, storage_literals):
                add_hunk(offset, address, before, after, name, label)
        except (ValueError, struct.error, IndexError) as error:
            failures.append(f"failed: storage-isolation ({error})")
    if failures:
        raise PatchError("\n".join(failures))
    return plan


def write_output(binary, output, patched, sign):
    if binary.resolve() == output.resolve():
        raise PatchError("output must differ from the input binary")
    output.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=output.name + ".", dir=output.parent)
    try:
        with os.fdopen(fd, "wb") as fp:
            fp.write(patched)
        shutil.copymode(binary, temporary)
        if sign:
            subprocess.run(["codesign", "--force", "--sign", "-", "--preserve-metadata=entitlements", temporary], check=True)
        os.replace(temporary, output)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def write_atomic_json(path, payload):
    path.parent.mkdir(parents=True, exist_ok=True)
    data = (json.dumps(payload, indent=2) + "\n").encode("utf-8")
    fd, temporary = tempfile.mkstemp(prefix=path.name + ".", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as fp:
            fp.write(data)
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def build_agylab_companion(image, patched_output, agylab_output, isolate_storage, storage_names, dry_run, state_dir=None):
    repo_root = Path(__file__).resolve().parents[2]
    if not (repo_root / "cmd" / "agylab" / "main.go").is_file():
        raise PatchError(f"cmd/agylab/main.go not found under {repo_root}")
    go_bin = shutil.which("go")
    if not go_bin:
        raise PatchError("go toolchain not found on PATH for --with-agylab")
    bin_name = "agylab.exe" if image.platform == "windows" else "agylab"
    agylab_bin = agylab_output or (patched_output.parent / bin_name)
    meta_path = agylab_bin.parent / "agylab-install.json"
    storage_list = [p.strip() for p in storage_names.split(",")] if isolate_storage else []
    meta = {
        "binary": str(patched_output.resolve()),
        "googleLogin": True,
        "isolateStorage": bool(isolate_storage),
        "storageNames": storage_list,
        "agylabPath": str(agylab_bin.resolve()),
    }
    if dry_run:
        print(f"agylab: would build {image.platform}/{image.arch} companion -> {agylab_bin}")
        print(f"agylab: would write install metadata -> {meta_path}")
        if state_dir is not None:
            print(f"agylab: would write install metadata -> {state_dir / 'agylab-install.json'}")
        return agylab_bin
    agylab_bin.parent.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env["GOOS"] = image.platform
    env["GOARCH"] = image.arch
    subprocess.run([go_bin, "build", "-o", str(agylab_bin.resolve()), "./cmd/agylab"], cwd=str(repo_root), env=env, check=True)
    write_atomic_json(meta_path, meta)
    if state_dir is not None:
        write_atomic_json(state_dir / "agylab-install.json", meta)
    print(f"agylab: built {agylab_bin} and wrote {meta_path}")
    print(f"agylab: run '{agylab_bin} --help' (or '{agylab_bin} init', '{agylab_bin} statusline --install', '{agylab_bin} supervisor')")
    return agylab_bin


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("json_path", type=Path)
    parser.add_argument("binary_path", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--dry-run", action="store_true", help="validate and display patches without writing a file")
    parser.add_argument("--no-renderer", action="store_true", help="skip embedded renderer ZIP ROLE_FILTER patch")
    parser.add_argument("--no-orchestrator", action="store_true", help="skip x86-64 Orchestrator role unlock patches")
    parser.add_argument("--isolate-storage", action="store_true", help="isolate Linux x86-64 CLI credential and fallback storage")
    parser.add_argument(
        "--storage-names",
        default="agy-lab-cli,.agy-cli,agy-lab-cli.plugins",
        help="comma-separated account(11),fallback(8),plugin(19) names for --isolate-storage",
    )
    parser.add_argument("--with-agylab", action="store_true", help="build Go agylab companion binary and write agylab-install.json")
    parser.add_argument("--agylab-output", type=Path, help="output path for agylab binary (defaults next to patched binary)")
    parser.add_argument("--agylab-state-dir", type=Path, help="optional state dir to also receive agylab-install.json")
    args = parser.parse_args(argv)
    try:
        extra_names = ()
        storage_literals = None
        if args.isolate_storage:
            extra_names = STORAGE_ACCOUNT_FUNCS + STORAGE_PAIRED_ACCOUNT_FUNCS + STORAGE_FALLBACK_FUNCS + (STORAGE_PLUGIN_FUNC,)
            parts = [p.strip().encode("utf-8") for p in args.storage_names.split(",")]
            if len(parts) != 3:
                raise PatchError("--storage-names must have 3 comma-separated entries")
            storage_literals = b"\0".join(parts) + b"\0"
        metadata, symbols = load_symbols(args.json_path, extra_names=extra_names)
        image = BinaryImage(args.binary_path.read_bytes())
        if metadata.get("Arch") not in (None, "", image.arch) or metadata.get("OS") not in (None, "", image.platform):
            raise PatchError("GoReSym JSON platform does not match the binary")
        plan = plan_patches(
            image,
            symbols,
            include_renderer=not args.no_renderer,
            include_orchestrator=not args.no_orchestrator,
            storage_literals=storage_literals,
        )
        applied = sum(before != after for _, _, before, after, _, _ in plan)
        for offset, va, before, after, name, label in plan:
            state = "already" if before == after else "apply"
            loc = f"VA {va:#x}" if va is not None else f"off {offset:#x}"
            detail = f"{len(before)} B -> {len(after)} B" if len(after) > 32 else f"{before.hex(' ')} -> {after.hex(' ')}"
            print(f"{state}: {name} [{label}] {loc}: {detail}")
        output = args.output or Path(str(args.binary_path) + ".patched")
        if not args.dry_run:
            patched = bytearray(image.data)
            for offset, _, _, after, _, _ in plan:
                patched[offset : offset + len(after)] = after
            write_output(args.binary_path, output, patched, image.platform == "darwin" and sys.platform == "darwin")
        print(f"{image.platform}/{image.arch}: {len(plan)} targets, {applied} applied, {len(plan) - applied} already patched" + (" (dry run)" if args.dry_run else f" -> {output}"))
        if args.with_agylab:
            build_agylab_companion(
                image,
                output,
                args.agylab_output,
                args.isolate_storage,
                args.storage_names,
                args.dry_run,
                state_dir=args.agylab_state_dir,
            )
        if image.platform == "darwin" and sys.platform != "darwin" and not args.dry_run:
            print(f"Sign on macOS before running: codesign --force --sign - --preserve-metadata=entitlements '{output.name}'")
        return 0
    except (OSError, ValueError, struct.error, subprocess.CalledProcessError) as error:
        print(str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
