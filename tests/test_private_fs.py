from __future__ import annotations

import contextlib
import ctypes
import errno
import inspect
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
from typing import Any, Callable, Optional
import unittest
from unittest import mock

from py_zerokit import atomic_io, private_fs


def _pack_sid_bytes(
    *,
    revision: int = 1,
    authority: int = 5,
    sub_authorities: tuple[int, ...] = (21, 100, 200, 1001),
    sub_auth_count_override: Optional[int] = None,
) -> bytes:
    count = len(sub_authorities) if sub_auth_count_override is None else sub_auth_count_override
    header = bytes([revision, count]) + authority.to_bytes(6, "big")
    body = b"".join(int(x).to_bytes(4, "little") for x in sub_authorities)
    return header + body


def _pack_ace_bytes(
    *,
    ace_type: int,
    ace_flags: int,
    mask: int,
    sid_bytes: bytes,
    size_override: Optional[int] = None,
) -> bytes:
    raw_len = 8 + len(sid_bytes)
    ace_size = raw_len if size_override is None else size_override
    hdr = bytes([ace_type, ace_flags]) + ace_size.to_bytes(2, "little")
    return hdr + mask.to_bytes(4, "little") + sid_bytes


def _make_fake_win32_api(
    *,
    user_sid: str = "S-1-5-21-100-200-1001",
    token_owner_sid: Optional[str] = None,
    path_specs: Optional[dict[str, dict[str, Any]]] = None,
    default_persistent_acls: bool = True,
    new_file_persistent_acls: Optional[bool] = None,
    open_process_token_err: int = 0,
    get_token_info_first_ok: bool = False,
    get_token_info_first_err: Optional[int] = None,
    get_token_info_first_needed: Optional[int] = None,
    get_token_info_second_err: int = 0,
    token_user_sid_null: bool = False,
    get_token_owner_first_ok: bool = False,
    get_token_owner_first_err: Optional[int] = None,
    get_token_owner_first_needed: Optional[int] = None,
    get_token_owner_second_err: int = 0,
    token_owner_sid_null: bool = False,
    convert_sid_fail_for: Optional[set[str]] = None,
    convert_sid_returns_null: bool = False,
    convert_sddl_err: int = 0,
    convert_sddl_returns_null: bool = False,
    get_sd_dacl_fail: bool = False,
    set_security_info_rc: int = 0,
    create_dir_side_effect: Optional[Callable[[str, Any], int]] = None,
    create_file_new_side_effect: Optional[Callable[[str, int, int, Any, int, int, Any], Any]] = None,
    open_osfhandle_side_effect: Optional[Callable[[Any, int], int]] = None,
    get_volume_info_fail: bool = False,
    get_file_info_fail: bool = False,
) -> tuple[private_fs._Win32SecurityApi, dict[str, Any]]:
    """Build a memory-backed Fake _Win32SecurityApi using real ctypes byte buffers."""

    class _SID_AND_ATTRIBUTES(ctypes.Structure):
        _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", ctypes.c_uint32)]

    class _TOKEN_USER(ctypes.Structure):
        _fields_ = [("User", _SID_AND_ATTRIBUTES)]

    class _TOKEN_OWNER(ctypes.Structure):
        _fields_ = [("Owner", ctypes.c_void_p)]

    class _SECURITY_ATTRIBUTES(ctypes.Structure):
        _fields_ = [
            ("nLength", ctypes.c_uint32),
            ("lpSecurityDescriptor", ctypes.c_void_p),
            ("bInheritHandle", ctypes.c_int),
        ]

    class _ACL_SIZE_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("AceCount", ctypes.c_uint32),
            ("AclBytesInUse", ctypes.c_uint32),
            ("AclBytesFree", ctypes.c_uint32),
        ]

    class _FILE_ATTRIBUTE_TAG_INFO(ctypes.Structure):
        _fields_ = [
            ("FileAttributes", ctypes.c_uint32),
            ("ReparseTag", ctypes.c_uint32),
        ]

    real_os_close = os.close
    invalid_handle = ctypes.c_void_p(-1).value
    assert invalid_handle is not None
    specs = dict(path_specs or {})
    state: dict[str, Any] = {
        "last_error": 0,
        "next_handle": 5000,
        "next_alloc": 90000,
        "open_handles": {},  # handle -> dict metadata
        "closed_handles": [],
        "created_handles": [],
        "live_allocs": {},  # ptr -> payload (for LocalFree tracking)
        "freed_allocs": [],
        "keepalive": [],  # keep ctypes buffers alive for duration of test
        "sid_by_addr": {},  # int addr -> sid str
        "convert_sid_calls": [],  # int addr passed to ConvertSidToStringSidW
        "wstr_by_addr": {},  # int addr -> python str
        "sd_by_ptr": {},  # int ptr -> dict
        "dacl_by_ptr": {},  # int ptr -> dict
        "set_security_calls": [],
        "create_dir_calls": [],
        "create_file_calls": [],
        "open_osfhandle_calls": [],
        "get_ace_calls": 0,
        "events": [],  # ordered lifecycle events for ordering assertions
    }

    def alloc_sid_buf(sid_str: str) -> int:
        raw = _pack_sid_bytes()
        buf = ctypes.create_string_buffer(raw, len(raw))
        state["keepalive"].append(buf)
        addr = ctypes.addressof(buf)
        state["sid_by_addr"][addr] = sid_str
        return addr

    def alloc_local_wstr(text: str) -> int:
        buf = ctypes.create_unicode_buffer(text)
        state["keepalive"].append(buf)
        addr = ctypes.addressof(buf)
        state["live_allocs"][addr] = ("wstr", text)
        state["wstr_by_addr"][addr] = text
        return addr

    def alloc_local_token(kind: str, payload: Any) -> int:
        ptr = state["next_alloc"]
        state["next_alloc"] += 16
        state["live_allocs"][ptr] = (kind, payload)
        return ptr

    def get_last_error() -> int:
        return int(state["last_error"])

    def set_last_error(code: int) -> None:
        state["last_error"] = int(code)

    def win_error(code: int) -> OSError:
        exc = OSError(errno.EIO, f"WinError {code}")
        exc.winerror = code  # type: ignore[attr-defined]
        return exc

    def get_current_process() -> int:
        return 0xFFFFFFFF

    def close_handle(handle: Any) -> int:
        hval = handle.value if isinstance(handle, ctypes.c_void_p) else int(handle)
        if hval not in state["open_handles"]:
            raise AssertionError(f"CloseHandle called on unknown or already-closed handle {hval}")
        hinfo = state["open_handles"].pop(hval)
        if hinfo.get("real_fd") is not None:
            real_os_close(hinfo.pop("real_fd"))
        state["events"].append(("CloseHandle", hval))
        state["closed_handles"].append(hval)
        return 1

    def local_free(ptr: Any) -> int:
        pval = ptr.value if isinstance(ptr, ctypes.c_void_p) else int(ptr)
        if pval not in state["live_allocs"]:
            raise AssertionError(f"LocalFree called on unknown or already-freed pointer {pval}")
        state["live_allocs"].pop(pval)
        state["freed_allocs"].append(pval)
        return 0

    def open_process_token(_proc: Any, _access: int, out_ptr: Any) -> int:
        if open_process_token_err:
            state["last_error"] = open_process_token_err
            return 0
        h = state["next_handle"]
        state["next_handle"] += 1
        state["open_handles"][h] = {"kind": "token"}
        out_ptr._obj.value = h
        return 1

    def get_token_information(
        _token: Any, info_class: int, buf: Any, buf_len: int, needed_ptr: Any
    ) -> int:
        if info_class == private_fs._TOKEN_USER_CLASS:
            struct_size = ctypes.sizeof(_TOKEN_USER)
            first_ok = get_token_info_first_ok
            first_err = get_token_info_first_err
            first_needed = get_token_info_first_needed
            second_err = get_token_info_second_err
            sid_null = token_user_sid_null
            target_sid = user_sid
        elif info_class == private_fs._TOKEN_OWNER_CLASS:
            struct_size = ctypes.sizeof(_TOKEN_OWNER)
            first_ok = get_token_owner_first_ok
            first_err = get_token_owner_first_err
            first_needed = get_token_owner_first_needed
            second_err = get_token_owner_second_err
            sid_null = token_owner_sid_null
            target_sid = user_sid if token_owner_sid is None else token_owner_sid
        else:
            raise AssertionError(f"Unexpected TOKEN_INFORMATION_CLASS: {info_class}")

        if buf is None:
            if first_needed is not None:
                needed_ptr._obj.value = first_needed
            else:
                needed_ptr._obj.value = struct_size
            if first_err is not None:
                state["last_error"] = first_err
            else:
                state["last_error"] = private_fs._ERROR_INSUFFICIENT_BUFFER
            return 1 if first_ok else 0
        if second_err:
            state["last_error"] = second_err
            return 0
        if buf_len < struct_size:
            state["last_error"] = private_fs._ERROR_INSUFFICIENT_BUFFER
            return 0
        if info_class == private_fs._TOKEN_USER_CLASS:
            tu = _TOKEN_USER.from_buffer(buf)
            tu.User.Sid = None if sid_null else alloc_sid_buf(target_sid)
            tu.User.Attributes = 0
        else:
            to = _TOKEN_OWNER.from_buffer(buf)
            to.Owner = None if sid_null else alloc_sid_buf(target_sid)
        needed_ptr._obj.value = struct_size
        return 1

    def convert_sid_to_string_sid(sid_ptr: Any, out_ptr: Any) -> int:
        addr = sid_ptr.value if isinstance(sid_ptr, ctypes.c_void_p) else int(sid_ptr)
        state["convert_sid_calls"].append(addr)
        sid_str = state["sid_by_addr"].get(addr)
        if sid_str is None:
            state["last_error"] = 1337
            return 0
        if convert_sid_fail_for and sid_str in convert_sid_fail_for:
            state["last_error"] = 1337
            return 0
        if convert_sid_returns_null:
            out_ptr._obj.value = None
            return 1
        out_ptr._obj.value = alloc_local_wstr(sid_str)
        return 1

    def convert_string_sd_to_sd(sddl: str, _rev: int, out_sd: Any, _out_size: Any) -> int:
        if convert_sddl_err:
            state["last_error"] = convert_sddl_err
            return 0
        if convert_sddl_returns_null:
            out_sd._obj.value = None
            return 1
        sd_ptr = alloc_local_token("sd_from_sddl", sddl)
        dacl_ptr = sd_ptr + 4
        state["sd_by_ptr"][sd_ptr] = {"sddl": sddl, "dacl_ptr": dacl_ptr}
        out_sd._obj.value = sd_ptr
        return 1

    def get_security_descriptor_dacl(
        sd_ptr: Any, present_ptr: Any, dacl_pp: Any, defaulted_ptr: Any
    ) -> int:
        if get_sd_dacl_fail:
            state["last_error"] = 87
            return 0
        pval = sd_ptr.value if isinstance(sd_ptr, ctypes.c_void_p) else int(sd_ptr)
        info = state["sd_by_ptr"][pval]
        present_ptr._obj.value = 1
        defaulted_ptr._obj.value = 0
        dacl_pp._obj.value = info["dacl_ptr"]
        return 1

    def _default_spec_for(path_str: str) -> Optional[dict[str, Any]]:
        if path_str in specs:
            return specs[path_str]
        # Fall back to real filesystem presence so atomic_write / mkdir tests work smoothly
        try:
            st = os.lstat(path_str)
        except FileNotFoundError:
            return None
        is_dir = stat.S_ISDIR(st.st_mode)
        attrs = private_fs._FILE_ATTRIBUTE_DIRECTORY if is_dir else private_fs._FILE_ATTRIBUTE_NORMAL
        return {
            "file_type": private_fs._FILE_TYPE_DISK,
            "attrs": attrs,
            "reparse_tag": 0,
            "persistent_acls": default_persistent_acls,
            "owner": user_sid,
            "control": private_fs._SE_DACL_PRESENT | private_fs._SE_DACL_PROTECTED,
            "aces": [
                (private_fs._ACCESS_ALLOWED_ACE_TYPE, 0x03 if is_dir else 0, user_sid),
                (private_fs._ACCESS_ALLOWED_ACE_TYPE, 0x03 if is_dir else 0, "S-1-5-18"),
                (private_fs._ACCESS_ALLOWED_ACE_TYPE, 0x03 if is_dir else 0, "S-1-5-32-544"),
            ],
        }

    def create_file(
        path_str: str,
        access: int,
        share: int,
        sa_ref: Any,
        disposition: int,
        flags: int,
        template: Any,
    ) -> int:
        sa_info = None
        if sa_ref is not None:
            sa_obj = sa_ref._obj
            sa_info = {
                "nLength": sa_obj.nLength,
                "lpSecurityDescriptor": sa_obj.lpSecurityDescriptor,
                "bInheritHandle": sa_obj.bInheritHandle,
                "sddl": state["sd_by_ptr"].get(sa_obj.lpSecurityDescriptor, {}).get("sddl"),
            }
        state["create_file_calls"].append(
            {
                "path": path_str,
                "access": access,
                "share": share,
                "sa": sa_info,
                "disposition": disposition,
                "flags": flags,
            }
        )
        if disposition == private_fs._CREATE_NEW:
            if create_file_new_side_effect is not None:
                return create_file_new_side_effect(
                    path_str, access, share, sa_ref, disposition, flags, template
                )
            # Create real exclusive file on disk for realistic tests
            try:
                real_fd = os.open(path_str, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            except FileExistsError:
                state["last_error"] = 80
                return invalid_handle
            except FileNotFoundError:
                state["last_error"] = 3
                return invalid_handle
            h = state["next_handle"]
            state["next_handle"] += 1
            file_acls = (
                default_persistent_acls
                if new_file_persistent_acls is None
                else new_file_persistent_acls
            )
            file_spec = dict(specs.get(path_str, {}))
            file_spec.setdefault("persistent_acls", file_acls)
            state["open_handles"][h] = {
                "kind": "new_file",
                "path": path_str,
                "real_fd": real_fd,
                "spec": file_spec,
            }
            state["created_handles"].append(h)
            return h

        # OPEN_EXISTING
        spec = _default_spec_for(path_str)
        if spec is None:
            state["last_error"] = 2
            return invalid_handle
        if spec.get("open_err"):
            state["last_error"] = spec["open_err"]
            return invalid_handle
        if (access & private_fs._WRITE_DAC) and spec.get("write_dac_err"):
            state["last_error"] = spec["write_dac_err"]
            return invalid_handle
        h = state["next_handle"]
        state["next_handle"] += 1
        state["open_handles"][h] = {"kind": "existing", "path": path_str, "spec": spec}
        return h

    def create_directory(path_str: str, sa_ref: Any) -> int:
        sa_obj = sa_ref._obj
        sddl = state["sd_by_ptr"].get(sa_obj.lpSecurityDescriptor, {}).get("sddl")
        state["create_dir_calls"].append(
            {
                "path": path_str,
                "nLength": sa_obj.nLength,
                "bInheritHandle": sa_obj.bInheritHandle,
                "sddl": sddl,
            }
        )
        if create_dir_side_effect is not None:
            return create_dir_side_effect(path_str, sa_ref)
        try:
            os.mkdir(path_str, 0o700)
        except FileExistsError:
            state["last_error"] = private_fs._ERROR_ALREADY_EXISTS
            return 0
        except FileNotFoundError:
            state["last_error"] = 3
            return 0
        return 1

    def get_file_type(handle: Any) -> int:
        hval = handle.value if isinstance(handle, ctypes.c_void_p) else int(handle)
        spec = state["open_handles"][hval]["spec"]
        return int(spec.get("file_type", private_fs._FILE_TYPE_DISK))

    def get_file_info_by_handle_ex(handle: Any, _cls: int, out_ref: Any, _size: int) -> int:
        if get_file_info_fail:
            state["last_error"] = 87
            return 0
        hval = handle.value if isinstance(handle, ctypes.c_void_p) else int(handle)
        spec = state["open_handles"][hval]["spec"]
        obj = out_ref._obj
        obj.FileAttributes = int(spec.get("attrs", private_fs._FILE_ATTRIBUTE_NORMAL))
        obj.ReparseTag = int(spec.get("reparse_tag", 0))
        return 1

    def get_volume_info_by_handle(
        handle: Any, _vn: Any, _vns: int, _sn: Any, _mcl: Any, fs_flags_ref: Any, _fsn: Any, _fsns: int
    ) -> int:
        if get_volume_info_fail:
            state["last_error"] = 5
            return 0
        hval = handle.value if isinstance(handle, ctypes.c_void_p) else int(handle)
        spec = state["open_handles"][hval]["spec"]
        has_acls = spec.get("persistent_acls", default_persistent_acls)
        fs_flags_ref._obj.value = private_fs._FILE_PERSISTENT_ACLS if has_acls else 0
        return 1

    def get_security_info(
        handle: Any,
        _obj_type: int,
        sec_info: int,
        owner_pp: Any,
        _group_pp: Any,
        dacl_pp: Any,
        _sacl_pp: Any,
        sd_pp: Any,
    ) -> int:
        hval = handle.value if isinstance(handle, ctypes.c_void_p) else int(handle)
        spec = state["open_handles"][hval]["spec"]
        if spec.get("get_sec_info_rc"):
            return int(spec["get_sec_info_rc"])

        sd_ptr = alloc_local_token("sd_from_get_sec_info", spec)
        state["sd_by_ptr"][sd_ptr] = spec
        sd_pp._obj.value = sd_ptr

        if owner_pp is not None and (sec_info & private_fs._OWNER_SECURITY_INFORMATION):
            owner = spec.get("owner", user_sid)
            owner_pp._obj.value = None if owner is None else alloc_sid_buf(owner)

        if dacl_pp is not None and (sec_info & private_fs._DACL_SECURITY_INFORMATION):
            if spec.get("null_dacl"):
                dacl_pp._obj.value = None
            else:
                dacl_ptr = sd_ptr + 8
                ace_buffers: list[tuple[int, int]] = []
                total_ace_bytes = 0
                for item in spec.get("aces", []):
                    if isinstance(item, bytes):
                        raw = item
                        sid_str = None
                    elif len(item) == 3:
                        ace_type, ace_flags, sid_str = item
                        sid_raw = _pack_sid_bytes()
                        raw = _pack_ace_bytes(
                            ace_type=ace_type,
                            ace_flags=ace_flags,
                            mask=0x001F01FF,
                            sid_bytes=sid_raw,
                        )
                    else:
                        raw, sid_str = item
                    buf = ctypes.create_string_buffer(raw, len(raw))
                    state["keepalive"].append(buf)
                    addr = ctypes.addressof(buf)
                    if sid_str is not None:
                        state["sid_by_addr"][addr + 8] = sid_str
                    ace_buffers.append((addr, len(raw)))
                    total_ace_bytes += len(raw)
                bytes_in_use = spec.get("acl_bytes_in_use", 8 + total_ace_bytes)
                ace_count = spec.get("ace_count_override", len(ace_buffers))
                state["dacl_by_ptr"][dacl_ptr] = {
                    "aces": ace_buffers,
                    "ace_count": ace_count,
                    "bytes_in_use": bytes_in_use,
                    "get_acl_info_fail": spec.get("get_acl_info_fail", False),
                    "get_ace_fail_idx": spec.get("get_ace_fail_idx"),
                }
                dacl_pp._obj.value = dacl_ptr
        return 0

    def get_security_descriptor_control(sd_ptr: Any, ctrl_ref: Any, rev_ref: Any) -> int:
        pval = sd_ptr.value if isinstance(sd_ptr, ctypes.c_void_p) else int(sd_ptr)
        spec = state["sd_by_ptr"][pval]
        if spec.get("get_sd_ctrl_fail"):
            return 0
        ctrl_ref._obj.value = int(
            spec.get(
                "control",
                private_fs._SE_DACL_PRESENT | private_fs._SE_DACL_PROTECTED,
            )
        )
        rev_ref._obj.value = 1
        return 1

    def get_acl_information(dacl_ptr: Any, out_ref: Any, _size: int, _cls: int) -> int:
        pval = dacl_ptr.value if isinstance(dacl_ptr, ctypes.c_void_p) else int(dacl_ptr)
        info = state["dacl_by_ptr"][pval]
        if info["get_acl_info_fail"]:
            return 0
        obj = out_ref._obj
        obj.AceCount = info["ace_count"]
        obj.AclBytesInUse = info["bytes_in_use"]
        obj.AclBytesFree = 0
        return 1

    def get_ace(dacl_ptr: Any, idx: int, out_pp: Any) -> int:
        state["get_ace_calls"] += 1
        pval = dacl_ptr.value if isinstance(dacl_ptr, ctypes.c_void_p) else int(dacl_ptr)
        info = state["dacl_by_ptr"][pval]
        if info["get_ace_fail_idx"] == idx or idx >= len(info["aces"]):
            return 0
        out_pp._obj.value = info["aces"][idx][0]
        return 1

    def set_security_info(
        handle: Any,
        obj_type: int,
        sec_info: int,
        owner: Any,
        group: Any,
        dacl: Any,
        sacl: Any,
    ) -> int:
        hval = handle.value if isinstance(handle, ctypes.c_void_p) else int(handle)
        hinfo = state["open_handles"][hval]
        # Look up SDDL corresponding to dacl_ptr
        dacl_val = dacl.value if isinstance(dacl, ctypes.c_void_p) else int(dacl)
        matched_sddl = None
        for sd_meta in state["sd_by_ptr"].values():
            if isinstance(sd_meta, dict) and sd_meta.get("dacl_ptr") == dacl_val:
                matched_sddl = sd_meta.get("sddl")
                break
        state["set_security_calls"].append(
            {
                "path": hinfo["path"],
                "obj_type": obj_type,
                "sec_info": sec_info,
                "owner": owner,
                "dacl": dacl_val,
                "sddl": matched_sddl,
            }
        )
        return set_security_info_rc

    def open_osfhandle(handle: Any, flags: int) -> int:
        hval = handle.value if isinstance(handle, ctypes.c_void_p) else int(handle)
        state["open_osfhandle_calls"].append((hval, flags))
        if open_osfhandle_side_effect is not None:
            return open_osfhandle_side_effect(hval, flags)
        hinfo = state["open_handles"].pop(hval)
        return int(hinfo["real_fd"])

    api = private_fs._Win32SecurityApi(
        token_user_cls=_TOKEN_USER,
        token_owner_cls=_TOKEN_OWNER,
        security_attributes_cls=_SECURITY_ATTRIBUTES,
        acl_size_info_cls=_ACL_SIZE_INFORMATION,
        file_attr_tag_info_cls=_FILE_ATTRIBUTE_TAG_INFO,
        invalid_handle_value=invalid_handle,
        byref=ctypes.byref,
        sizeof=ctypes.sizeof,
        c_void_p=ctypes.c_void_p,
        c_int=ctypes.c_int,
        c_uint16=ctypes.c_uint16,
        c_uint32=ctypes.c_uint32,
        create_string_buffer=ctypes.create_string_buffer,
        string_at=ctypes.string_at,
        wstring_at=ctypes.wstring_at,
        get_last_error=get_last_error,
        set_last_error=set_last_error,
        win_error=win_error,
        open_osfhandle=open_osfhandle,
        get_current_process=get_current_process,
        close_handle=close_handle,
        local_free=local_free,
        create_file=create_file,
        create_directory=create_directory,
        get_file_type=get_file_type,
        get_file_info_by_handle_ex=get_file_info_by_handle_ex,
        get_volume_info_by_handle=get_volume_info_by_handle,
        open_process_token=open_process_token,
        get_token_information=get_token_information,
        convert_sid_to_string_sid=convert_sid_to_string_sid,
        convert_string_sd_to_sd=convert_string_sd_to_sd,
        get_security_descriptor_control=get_security_descriptor_control,
        get_security_descriptor_dacl=get_security_descriptor_dacl,
        get_security_info=get_security_info,
        set_security_info=set_security_info,
        get_acl_information=get_acl_information,
        get_ace=get_ace,
    )
    return api, state


@contextlib.contextmanager
def _patch_win32_env(api: private_fs._Win32SecurityApi):
    with mock.patch.object(private_fs.os, "name", "nt"):
        with mock.patch.object(atomic_io.os, "name", "nt"):
            with mock.patch.object(private_fs, "_load_win32_security_api", return_value=api):
                yield


class TestPrivateFsPureHelpersAndContract(unittest.TestCase):
    def test_public_api_surface_and_frozen_signatures(self) -> None:
        self.assertEqual(
            private_fs.__all__,
            [
                "DirectorySyncError",
                "UnsafeTargetError",
                "atomic_write_private_bytes",
                "atomic_write_private_text",
                "chmod_private",
                "create_private_exclusive_fd",
                "is_owned_by_current_user",
                "is_private_path",
                "is_reparse_link",
                "mkdir_private",
                "verify_private_dir",
            ],
        )
        self.assertIs(private_fs.UnsafeTargetError, atomic_io.UnsafeTargetError)
        self.assertIs(private_fs.DirectorySyncError, atomic_io.DirectorySyncError)
        self.assertFalse(hasattr(private_fs, "UnsafePathError"))

        expected_sigs: dict[str, list[str]] = {
            "is_reparse_link": ["st"],
            "is_owned_by_current_user": ["path", "follow_symlinks"],
            "is_private_path": ["path"],
            "chmod_private": ["path"],
            "verify_private_dir": ["path"],
            "mkdir_private": ["path", "parents", "exist_ok"],
            "create_private_exclusive_fd": ["path"],
            "atomic_write_private_bytes": ["path", "data", "dir_sync"],
            "atomic_write_private_text": [
                "path",
                "text",
                "encoding",
                "errors",
                "newline",
                "dir_sync",
            ],
        }
        forbidden_params = {"expected_uid", "st", "is_dir", "tighten", "ensure_parent", "mode"}
        for name, params in expected_sigs.items():
            sig = inspect.signature(getattr(private_fs, name))
            self.assertEqual(list(sig.parameters), params, msg=f"Signature mismatch for {name}")
            if name != "is_reparse_link":
                self.assertEqual(
                    set(sig.parameters) & forbidden_params,
                    set(),
                    msg=f"Forbidden parameter leaked in {name}",
                )

    def test_sddl_builder_and_path_helpers(self) -> None:
        sid = "S-1-5-21-1-2-1001"
        self.assertEqual(
            private_fs._win32_private_sddl(sid, is_dir=True),
            f"O:{sid}D:P(A;OICI;FA;;;{sid})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",
        )
        self.assertEqual(
            private_fs._win32_private_sddl(sid, is_dir=False),
            f"O:{sid}D:P(A;;FA;;;{sid})(A;;FA;;;SY)(A;;FA;;;BA)",
        )

        # Safe Windows paths
        for ok in (
            "",
            r"C:\Users\alice\secret.json",
            r"c:/Users/alice/my.con",
            r"\\?\C:\Users\alice\console.txt",
            r"\\?\C:\\",
            r"\\server\share\dir\file.dat",
            r"dir\.\sub\..\file.txt",
        ):
            self.assertFalse(private_fs._is_unsafe_windows_path(ok), msg=ok)

        # Unsafe Windows paths (ADS, device namespaces, raw extended drive, \\?\ with ./.. or /,
        # reserved DOS & superscript names)
        for bad in (
            r"\\.\pipe\demo",
            "//./COM1",
            r"\\?\pipe\demo",
            r"\\?\C:",
            r"\\?\Volume{1234}\foo",
            r"//?/C:/Users/alice/file.txt",
            r"\\?\C:\work/config.json",
            r"\\?\C:\work\missing\..\config.json",
            r"\\?\C:\work\.\config.json",
            r"\\?\C:\work\file.txt:ads",
            r"\\?\C:\work\CON",
            r"C:\Users\alice\file.txt:secret",
            r"file.txt:ads:$DATA",
            r":stream",
            r"C:\Users\alice\CON",
            r"C:\Users\alice\con.txt",
            r"C:\Users\alice\NUL.json",
            r"C:\Users\alice\aux .txt",
            r"C:\Users\alice\COM1.log",
            r"C:\Users\alice\lpt9",
            r"C:\Users\alice\CONIN$",
            r"C:\Users\alice\conout$.txt",
            "C:\\Users\\alice\\COM\u00b9",
            "C:\\Users\\alice\\com\u00b9.txt",
            "C:\\Users\\alice\\COM\u00b2 .log",
            "C:\\Users\\alice\\dir\\com\u00b3\\file.txt",
            "C:\\Users\\alice\\LPT\u00b9.",
            "C:\\Users\\alice\\lpt\u00b2.dat",
            "C:\\Users\\alice\\LPT\u00b3",
        ):
            self.assertTrue(private_fs._is_unsafe_windows_path(bad), msg=bad)

        # Trailing slash stripping (including bare drive C:, drive root C:\, \\?\C:\, UNC roots)
        with mock.patch.object(private_fs.os, "name", "posix"):
            self.assertEqual(private_fs._strip_trailing_slashes(""), ("", False))
            self.assertEqual(private_fs._strip_trailing_slashes("/"), ("/", False))
            self.assertEqual(private_fs._strip_trailing_slashes("///"), ("/", False))
            self.assertEqual(private_fs._strip_trailing_slashes("/tmp/a/"), ("/tmp/a", True))
            self.assertEqual(private_fs._strip_trailing_slashes("/tmp/a"), ("/tmp/a", False))
        with mock.patch.object(private_fs.os, "name", "nt"):
            self.assertEqual(private_fs._strip_trailing_slashes(""), ("", False))
            self.assertEqual(private_fs._strip_trailing_slashes("\\"), ("\\", False))
            # Bare drive "C:" MUST stay "C:" (drive-relative CWD), never "C:\\" (volume root)
            self.assertEqual(private_fs._strip_trailing_slashes("C:"), ("C:", False))
            self.assertEqual(private_fs._strip_trailing_slashes("C:\\"), ("C:\\", False))
            self.assertEqual(private_fs._strip_trailing_slashes("C:/"), ("C:\\", False))
            self.assertEqual(private_fs._strip_trailing_slashes("C:\\dir\\"), ("C:\\dir", True))
            self.assertEqual(private_fs._strip_trailing_slashes("C:dir\\"), ("C:dir", True))
            # Extended-length drive root preserves trailing backslash; non-root strips it
            self.assertEqual(private_fs._strip_trailing_slashes("\\\\?\\C:\\"), ("\\\\?\\C:\\", False))
            self.assertEqual(private_fs._strip_trailing_slashes("\\\\?\\C:"), ("\\\\?\\C:", False))
            self.assertEqual(
                private_fs._strip_trailing_slashes("\\\\?\\C:\\foo\\"), ("\\\\?\\C:\\foo", True)
            )
            # UNC share roots preserve trailing backslash; subpaths strip it
            self.assertEqual(
                private_fs._strip_trailing_slashes("\\\\srv\\share\\"), ("\\\\srv\\share\\", False)
            )
            self.assertEqual(
                private_fs._strip_trailing_slashes("\\\\srv\\share"), ("\\\\srv\\share", False)
            )
            self.assertEqual(
                private_fs._strip_trailing_slashes("\\\\srv\\share\\sub\\"),
                ("\\\\srv\\share\\sub", True),
            )
            # Trailing ".", "..", "C:.", and "C:.." syntactically require a directory target
            for dot_path in (
                ".",
                "..",
                "C:.",
                "C:..",
                "C:\\work\\file.txt\\.",
                "C:/work/file.txt/.",
                "C:\\work\\file.txt\\child\\..",
                "C:/work/file.txt/child/..",
            ):
                self.assertEqual(
                    private_fs._strip_trailing_slashes(dot_path),
                    (dot_path, True),
                    msg=dot_path,
                )

        # _win32_abspath behavior on empty, extended \\?\ paths, and native Windows sep="\\"
        self.assertEqual(private_fs._win32_abspath(""), "")
        with mock.patch.object(private_fs.os.path, "sep", "\\"):
            with mock.patch.object(
                private_fs.os.path, "abspath", return_value="D:\\work"
            ) as abs_mock:
                self.assertEqual(private_fs._win32_abspath("D:"), "D:\\work")
                # Validated extended-length paths bypass ntpath.abspath / normpath
                self.assertEqual(
                    private_fs._win32_abspath("\\\\?\\C:\\work\\config.json"),
                    "\\\\?\\C:\\work\\config.json",
                )
            abs_mock.assert_called_once_with("D:")

        # _collect_missing_dirs handles bare single-segment relative paths directly
        with mock.patch.object(
            private_fs.os, "lstat", side_effect=FileNotFoundError(errno.ENOENT, "missing")
        ):
            self.assertEqual(private_fs._collect_missing_dirs("rel_child"), (".", ["rel_child"]))

        # Embedded NUL & bytes path validation
        with self.assertRaises(TypeError):
            private_fs._fspath_str(b"/tmp/bad")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            private_fs._fspath_str("/tmp/bad\x00path")

    def test_ace_header_and_sid_bounds_validation(self) -> None:
        self.assertIsNone(private_fs._parse_and_validate_ace_header(b"\x00\x00"))
        self.assertIsNone(private_fs._parse_and_validate_ace_header(b"\x00\x00\x03\x00"))
        self.assertIsNone(private_fs._parse_and_validate_ace_header(b"\x00\x20\x14\x00"))
        self.assertIsNone(private_fs._parse_and_validate_ace_header(b"\x00\x40\x14\x00"))
        self.assertEqual(
            private_fs._parse_and_validate_ace_header(b"\x00\x1f\x14\x00"),
            (0, 0x1F, 20),
        )

        self.assertFalse(private_fs._validate_ace_sid_bounds(15, 1, 0))
        self.assertFalse(private_fs._validate_ace_sid_bounds(20, 2, 1))
        self.assertFalse(private_fs._validate_ace_sid_bounds(128, 1, 16))
        self.assertFalse(private_fs._validate_ace_sid_bounds(28, 1, 4))  # needs 16 + 16 = 32
        self.assertTrue(private_fs._validate_ace_sid_bounds(32, 1, 4))
        self.assertTrue(private_fs._validate_ace_sid_bounds(36, 1, 4))

    def test_win32_oserror_mapping_and_collect_missing_dirs_root_error(self) -> None:
        api, _ = _make_fake_win32_api()
        for code, cls, err_no in (
            (2, FileNotFoundError, errno.ENOENT),
            (3, FileNotFoundError, errno.ENOENT),
            (5, PermissionError, errno.EACCES),
            (32, PermissionError, errno.EACCES),
            (80, FileExistsError, errno.EEXIST),
            (183, FileExistsError, errno.EEXIST),
            (267, NotADirectoryError, errno.ENOTDIR),
            (1314, PermissionError, errno.EPERM),
            (112, OSError, errno.EIO),
        ):
            exc = private_fs._win32_oserror(api, code, "C:\\x")
            self.assertIsInstance(exc, cls)
            self.assertEqual(exc.errno, err_no)
            self.assertEqual(getattr(exc, "winerror", None), code)
            self.assertEqual(exc.filename, "C:\\x")

        with mock.patch.object(
            private_fs.os, "lstat", side_effect=FileNotFoundError(errno.ENOENT, "missing")
        ):
            with self.assertRaises(FileNotFoundError):
                private_fs._collect_missing_dirs("/")

    @unittest.skipIf(os.name == "nt", "POSIX lazy-import check")
    def test_posix_import_and_usage_does_not_load_ctypes_msvcrt_or_pathlib(self) -> None:
        src_dir = str(Path(__file__).resolve().parents[1] / "src")
        with tempfile.TemporaryDirectory() as tmp:
            code = (
                "import os, sys\n"
                "from py_zerokit import private_fs\n"
                "root = sys.argv[1]\n"
                "d = os.path.join(root, 'pdir')\n"
                "private_fs.mkdir_private(d)\n"
                "private_fs.verify_private_dir(d)\n"
                "f = os.path.join(d, 'secret.txt')\n"
                "private_fs.atomic_write_private_text(f, 'ok\\n')\n"
                "assert private_fs.is_private_path(f)\n"
                "assert private_fs.is_owned_by_current_user(f)\n"
                "for mod in ('ctypes', 'msvcrt', 'pathlib'):\n"
                "    assert mod not in sys.modules, f'unexpected eager import: {mod}'\n"
            )
            env = dict(os.environ)
            env["PYTHONPATH"] = src_dir
            proc = subprocess.run(
                [sys.executable, "-W", "error::ResourceWarning", "-c", code, tmp],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)


@unittest.skipIf(os.name == "nt", "POSIX-only private_fs tests")
class TestPrivateFsPosix(unittest.TestCase):
    def test_is_reparse_link_and_ownership_checks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            reg = root / "reg.txt"
            reg.write_bytes(b"hi")
            sub = root / "sub"
            sub.mkdir()
            sym = root / "sym.txt"
            sym.symlink_to(reg)
            sym_dir = root / "sym_dir"
            sym_dir.symlink_to(sub)
            dangling = root / "dangling"
            dangling.symlink_to(root / "missing")

            self.assertFalse(private_fs.is_reparse_link(os.lstat(reg)))
            self.assertFalse(private_fs.is_reparse_link(os.lstat(sub)))
            self.assertTrue(private_fs.is_reparse_link(os.lstat(sym)))
            self.assertTrue(private_fs.is_reparse_link(os.lstat(dangling)))

            self.assertTrue(private_fs.is_owned_by_current_user(reg))
            self.assertTrue(private_fs.is_owned_by_current_user(sub))
            self.assertFalse(private_fs.is_owned_by_current_user(sym))
            self.assertFalse(private_fs.is_owned_by_current_user(sym_dir))
            self.assertFalse(private_fs.is_owned_by_current_user(str(sym_dir) + "/"))
            self.assertFalse(private_fs.is_owned_by_current_user(str(reg) + "/"))
            self.assertFalse(private_fs.is_owned_by_current_user(dangling))
            self.assertFalse(private_fs.is_owned_by_current_user(root / "nope"))
            self.assertTrue(private_fs.is_owned_by_current_user(sym, follow_symlinks=True))
            self.assertTrue(private_fs.is_owned_by_current_user(sym_dir, follow_symlinks=True))
            self.assertFalse(private_fs.is_owned_by_current_user(dangling, follow_symlinks=True))

            with mock.patch.object(private_fs.os, "geteuid", return_value=os.geteuid() + 1):
                self.assertFalse(private_fs.is_owned_by_current_user(reg))

            with self.assertRaises(TypeError):
                private_fs.is_owned_by_current_user(reg, follow_symlinks=1)  # type: ignore[arg-type]

    def test_is_private_path_read_only_and_rejects_links_specials_and_wide_modes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            priv_file = root / "priv.txt"
            priv_file.write_bytes(b"ok")
            os.chmod(priv_file, 0o600)

            wide_file = root / "wide.txt"
            wide_file.write_bytes(b"ok")
            os.chmod(wide_file, 0o644)

            priv_dir = root / "priv_dir"
            priv_dir.mkdir(mode=0o700)
            os.chmod(priv_dir, 0o700)

            wide_dir = root / "wide_dir"
            wide_dir.mkdir(mode=0o755)
            os.chmod(wide_dir, 0o755)

            sym = root / "sym"
            sym.symlink_to(priv_file)
            sym_dir = root / "sym_dir"
            sym_dir.symlink_to(priv_dir)
            fifo = root / "pipe"
            os.mkfifo(fifo, 0o600)

            self.assertTrue(private_fs.is_private_path(priv_file))
            self.assertTrue(private_fs.is_private_path(priv_dir))
            self.assertTrue(private_fs.is_private_path(str(priv_dir) + "/"))
            self.assertFalse(private_fs.is_private_path(str(priv_file) + "/"))
            self.assertFalse(private_fs.is_private_path(wide_file))
            self.assertFalse(private_fs.is_private_path(wide_dir))
            self.assertFalse(private_fs.is_private_path(sym))
            self.assertFalse(private_fs.is_private_path(str(sym_dir) + "/"))
            self.assertFalse(private_fs.is_private_path(fifo))
            self.assertFalse(private_fs.is_private_path(root / "missing"))
            # Confirm read-only: wide_file still 0o644
            self.assertEqual(stat.S_IMODE(wide_file.stat().st_mode), 0o644)

            with mock.patch.object(private_fs.os, "geteuid", return_value=os.geteuid() + 1):
                self.assertFalse(private_fs.is_private_path(priv_file))

    def test_chmod_private_posix_rules_and_no_racy_fallback_for_0000(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            f = root / "f.txt"
            f.write_bytes(b"hello")
            os.chmod(f, 0o644)
            private_fs.chmod_private(f)
            self.assertEqual(stat.S_IMODE(f.stat().st_mode), 0o600)

            d = root / "d"
            d.mkdir()
            os.chmod(d, 0o755)
            private_fs.chmod_private(d)
            self.assertEqual(stat.S_IMODE(d.stat().st_mode), 0o700)

            # Trailing slash on regular file rejected
            with self.assertRaises(private_fs.UnsafeTargetError) as ctx_ts:
                private_fs.chmod_private(str(f) + "/")
            self.assertEqual(ctx_ts.exception.errno, errno.ENOTDIR)

            # Symlink & trailing-slash symlink rejected
            sym = root / "sym"
            sym.symlink_to(f)
            with self.assertRaises(private_fs.UnsafeTargetError) as ctx_s:
                private_fs.chmod_private(sym)
            self.assertEqual(ctx_s.exception.errno, errno.ELOOP)

            sym_d = root / "sym_d"
            sym_d.symlink_to(d)
            with self.assertRaises(private_fs.UnsafeTargetError) as ctx_sd:
                private_fs.chmod_private(str(sym_d) + "/")
            self.assertEqual(ctx_sd.exception.errno, errno.ELOOP)

            # FIFO rejected
            fifo = root / "pipe"
            os.mkfifo(fifo, 0o600)
            with self.assertRaises(private_fs.UnsafeTargetError) as ctx_fifo:
                private_fs.chmod_private(fifo)
            self.assertEqual(ctx_fifo.exception.errno, errno.EINVAL)

            # Missing -> FileNotFoundError
            with self.assertRaises(FileNotFoundError):
                private_fs.chmod_private(root / "missing")

            # Foreign UID -> UnsafeTargetError(EPERM)
            with mock.patch.object(private_fs.os, "geteuid", return_value=os.geteuid() + 1):
                with self.assertRaises(private_fs.UnsafeTargetError) as ctx_uid:
                    private_fs.chmod_private(f)
                self.assertEqual(ctx_uid.exception.errno, errno.EPERM)

            # Write-only regular file (0o200) recovers via O_WRONLY | O_NOFOLLOW without truncating
            if os.geteuid() != 0:
                wo = root / "wo.txt"
                wo.write_bytes(b"keep-me")
                os.chmod(wo, 0o200)
                try:
                    private_fs.chmod_private(wo)
                    self.assertEqual(stat.S_IMODE(wo.stat().st_mode), 0o600)
                    self.assertEqual(wo.read_bytes(), b"keep-me")
                finally:
                    os.chmod(wo, 0o600)

                # 0o000 file and 0o000 directory MUST propagate PermissionError (never os.chmod fallback)
                zero_f = root / "zero.txt"
                zero_f.write_bytes(b"x")
                os.chmod(zero_f, 0o000)
                zero_d = root / "zero_dir"
                zero_d.mkdir()
                os.chmod(zero_d, 0o000)
                chmod_spy = mock.Mock(side_effect=AssertionError("os.chmod fallback is forbidden"))
                try:
                    with mock.patch.object(private_fs.os, "chmod", chmod_spy):
                        with self.assertRaises(PermissionError):
                            private_fs.chmod_private(zero_f)
                        with self.assertRaises(PermissionError):
                            private_fs.chmod_private(zero_d)
                    chmod_spy.assert_not_called()
                finally:
                    os.chmod(zero_f, 0o600)
                    os.chmod(zero_d, 0o700)

    def test_chmod_private_posix_race_and_ignored_mode_checks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            f = root / "f.txt"
            f.write_bytes(b"a")
            d = root / "d"
            d.mkdir()

            # Race: target replaced by symlink between lstat and os.open -> UnsafeTargetError(ELOOP)
            sym_st = SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_uid=os.geteuid())
            real_lstat = os.lstat
            lstat_calls = 0

            def racing_lstat(p: str) -> Any:
                nonlocal lstat_calls
                lstat_calls += 1
                if lstat_calls == 1:
                    return real_lstat(p)
                return sym_st

            with mock.patch.object(private_fs.os, "lstat", side_effect=racing_lstat):
                with mock.patch.object(
                    private_fs.os, "open", side_effect=OSError(errno.ELOOP, "link")
                ):
                    with self.assertRaises(private_fs.UnsafeTargetError) as ctx:
                        private_fs.chmod_private(f)
            self.assertEqual(ctx.exception.errno, errno.ELOOP)

            # Ancestor ELOOP (second lstat fails) re-raises raw OSError
            lstat_calls = 0

            def ancestor_eloop_lstat(p: str) -> Any:
                nonlocal lstat_calls
                lstat_calls += 1
                if lstat_calls == 1:
                    return real_lstat(p)
                raise OSError(errno.ELOOP, "ancestor loop")

            with mock.patch.object(private_fs.os, "lstat", side_effect=ancestor_eloop_lstat):
                with mock.patch.object(
                    private_fs.os, "open", side_effect=OSError(errno.ELOOP, "ancestor loop")
                ):
                    with self.assertRaises(OSError) as ctx2:
                        private_fs.chmod_private(f)
            self.assertNotIsInstance(ctx2.exception, private_fs.UnsafeTargetError)

            # Non-ELOOP/ENOTDIR open error propagates; ENOTDIR on non-symlink also propagates
            with mock.patch.object(private_fs.os, "open", side_effect=OSError(errno.EIO, "io")):
                with self.assertRaises(OSError) as ctx3:
                    private_fs.chmod_private(f)
            self.assertEqual(ctx3.exception.errno, errno.EIO)

            with mock.patch.object(private_fs.os, "open", side_effect=OSError(errno.ENOTDIR, "not dir")):
                with self.assertRaises(OSError) as ctx3b:
                    private_fs.chmod_private(d)
            self.assertNotIsInstance(ctx3b.exception, private_fs.UnsafeTargetError)
            self.assertEqual(ctx3b.exception.errno, errno.ENOTDIR)

            # fstat uid mismatch, type mismatch (dir->file, file->dir), and ignored fchmod -> ENOTSUP
            euid = os.geteuid()
            with mock.patch.object(
                private_fs.os,
                "fstat",
                return_value=SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=euid + 1),
            ):
                with self.assertRaises(private_fs.UnsafeTargetError) as ctx4:
                    private_fs.chmod_private(f)
            self.assertEqual(ctx4.exception.errno, errno.EPERM)

            with mock.patch.object(
                private_fs.os,
                "fstat",
                return_value=SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=euid),
            ):
                with self.assertRaises(private_fs.UnsafeTargetError) as ctx5:
                    private_fs.chmod_private(d)
            self.assertEqual(ctx5.exception.errno, errno.ENOTDIR)

            with mock.patch.object(
                private_fs.os,
                "fstat",
                return_value=SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_uid=euid),
            ):
                with self.assertRaises(private_fs.UnsafeTargetError) as ctx6:
                    private_fs.chmod_private(f)
            self.assertEqual(ctx6.exception.errno, errno.EINVAL)

            # Strict readback: any mode != 0o600 (file) or != 0o700 (dir) raises ENOTSUP,
            # even when group/other bits are zero (e.g. 0o700 on file or 0o400 on dir).
            for target_obj, base_mode, readback_mode in (
                (f, stat.S_IFREG | 0o644, stat.S_IFREG | 0o644),
                (f, stat.S_IFREG | 0o700, stat.S_IFREG | 0o700),
                (f, stat.S_IFREG | 0o400, stat.S_IFREG | 0o400),
                (d, stat.S_IFDIR | 0o500, stat.S_IFDIR | 0o500),
            ):
                with mock.patch.object(
                    private_fs.os,
                    "fstat",
                    side_effect=[
                        SimpleNamespace(st_mode=base_mode, st_uid=euid),
                        SimpleNamespace(st_mode=readback_mode, st_uid=euid),
                    ],
                ):
                    with self.assertRaises(OSError) as ctx7:
                        private_fs.chmod_private(target_obj)
                self.assertEqual(ctx7.exception.errno, private_fs._ENOTSUP)

    def test_verify_private_dir_and_mkdir_private_no_re_acl_invariant(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            os.chmod(root, 0o755)

            # Nested mkdir_private does NOT alter existing broad parent root (0o755)
            nested = root / "a" / "b" / "c"
            self.assertIsNone(private_fs.mkdir_private(nested, parents=True, exist_ok=True))
            self.assertEqual(stat.S_IMODE(root.stat().st_mode), 0o755)
            for p in (root / "a", root / "a" / "b", nested):
                self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o700)
                self.assertIsNone(private_fs.verify_private_dir(p))

            # Relative path in cwd
            old_cwd = os.getcwd()
            os.chdir(tmp)
            try:
                private_fs.mkdir_private("rel_priv")
                self.assertEqual(stat.S_IMODE((root / "rel_priv").stat().st_mode), 0o700)
            finally:
                os.chdir(old_cwd)

            # exist_ok=True on existing private dir NEVER calls fchmod or chmod
            fchmod_spy = mock.Mock(side_effect=AssertionError("must not re-chmod existing dir"))
            with mock.patch.object(private_fs.os, "fchmod", fchmod_spy):
                private_fs.mkdir_private(nested, exist_ok=True)
            fchmod_spy.assert_not_called()

            # exist_ok=True on existing WIDE dir raises UnsafeTargetError WITHOUT modifying mode
            wide = root / "wide"
            wide.mkdir()
            os.chmod(wide, 0o755)
            with self.assertRaises(private_fs.UnsafeTargetError) as ctx_w:
                private_fs.mkdir_private(wide, exist_ok=True)
            self.assertEqual(ctx_w.exception.errno, errno.EPERM)
            self.assertEqual(stat.S_IMODE(wide.stat().st_mode), 0o755)

            # exist_ok=False on existing private dir raises FileExistsError
            with self.assertRaises(FileExistsError):
                private_fs.mkdir_private(nested, exist_ok=False)

            # parents=False with missing parent raises FileNotFoundError
            with self.assertRaises(FileNotFoundError):
                private_fs.mkdir_private(root / "no_parent" / "child", parents=False)

            # verify_private_dir error matrix
            with self.assertRaises(FileNotFoundError):
                private_fs.verify_private_dir(root / "missing")

            f = root / "file.txt"
            f.write_bytes(b"x")
            os.chmod(f, 0o600)
            with self.assertRaises(private_fs.UnsafeTargetError) as ctx_f:
                private_fs.verify_private_dir(f)
            self.assertEqual(ctx_f.exception.errno, errno.ENOTDIR)

            sym = root / "sym"
            sym.symlink_to(nested)
            with self.assertRaises(private_fs.UnsafeTargetError) as ctx_s:
                private_fs.verify_private_dir(str(sym) + "/")
            self.assertEqual(ctx_s.exception.errno, errno.ELOOP)

            with mock.patch.object(private_fs.os, "geteuid", return_value=os.geteuid() + 1):
                with self.assertRaises(private_fs.UnsafeTargetError) as ctx_u:
                    private_fs.verify_private_dir(nested)
                self.assertEqual(ctx_u.exception.errno, errno.EPERM)

            # Type validation for bool kwargs
            with self.assertRaises(TypeError):
                private_fs.mkdir_private(nested, parents=1)  # type: ignore[arg-type]
            with self.assertRaises(TypeError):
                private_fs.mkdir_private(nested, exist_ok=0)  # type: ignore[arg-type]

    def test_mkdir_private_posix_races_and_ignored_mode_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            euid = os.geteuid()

            # Filesystem silently ignores 0o700 (both wide 0o755 and non-0o700 like 0o500)
            # -> closes fd, removes dir, raises ENOTSUP
            for bad_dir_mode in (stat.S_IFDIR | 0o755, stat.S_IFDIR | 0o500):
                target = root / f"ignored_dir_{bad_dir_mode:o}"
                opened_fds: list[int] = []
                real_open = os.open

                def tracking_open(p: str, flags: int, *args: int) -> int:
                    fd = real_open(p, flags, *args)
                    opened_fds.append(fd)
                    return fd

                with mock.patch.object(private_fs.os, "open", side_effect=tracking_open):
                    with mock.patch.object(
                        private_fs.os,
                        "fstat",
                        return_value=SimpleNamespace(st_mode=bad_dir_mode, st_uid=euid),
                    ):
                        with self.assertRaises(OSError) as ctx:
                            private_fs.mkdir_private(target)
                self.assertEqual(ctx.exception.errno, private_fs._ENOTSUP)
                self.assertFalse(target.exists())
                self.assertEqual(len(opened_fds), 1)
                with self.assertRaises(OSError) as fd_ctx:
                    os.fstat(opened_fds[0])
                self.assertEqual(fd_ctx.exception.errno, errno.EBADF)

            # os.open() failure after os.mkdir() cleans up the newly created empty directory
            open_fail_dir = root / "open_fail_dir"
            chmod_spy = mock.Mock(side_effect=AssertionError("os.chmod fallback is forbidden"))
            with mock.patch.object(
                private_fs.os, "open", side_effect=PermissionError(errno.EACCES, "cannot open dir")
            ):
                with mock.patch.object(private_fs.os, "chmod", chmod_spy):
                    with self.assertRaises(PermissionError):
                        private_fs.mkdir_private(open_fail_dir)
            self.assertFalse(open_fail_dir.exists())
            chmod_spy.assert_not_called()

            # Relative path is anchored at entry so a CWD change before os.open() failure
            # removes ONLY dir_a/cache and never touches an unrelated dir_b/cache.
            dir_a = root / "cwd_a"
            dir_b = root / "cwd_b"
            dir_a.mkdir()
            dir_b.mkdir()
            unrelated_cache = dir_b / "cache"
            unrelated_cache.mkdir()
            old_cwd = os.getcwd()
            os.chdir(dir_a)
            try:
                def chdir_and_fail_open(*_args: Any, **_kwargs: Any) -> int:
                    os.chdir(dir_b)
                    raise OSError(errno.EMFILE, "too many open files")

                with mock.patch.object(private_fs.os, "open", side_effect=chdir_and_fail_open):
                    with self.assertRaises(OSError) as ctx_cwd:
                        private_fs.mkdir_private("cache")
            finally:
                os.chdir(old_cwd)
            self.assertEqual(ctx_cwd.exception.errno, errno.EMFILE)
            self.assertFalse((dir_a / "cache").exists())
            self.assertTrue(unrelated_cache.is_dir())

            # Unexpected uid after mkdir -> removes dir, raises UnsafeTargetError(EPERM)
            target_uid = root / "bad_uid_dir"
            with mock.patch.object(
                private_fs.os,
                "fstat",
                return_value=SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_uid=euid + 1),
            ):
                with self.assertRaises(private_fs.UnsafeTargetError) as ctx_u:
                    private_fs.mkdir_private(target_uid)
            self.assertEqual(ctx_u.exception.errno, errno.EPERM)
            self.assertFalse(target_uid.exists())

            # Concurrent FileExistsError race on intermediate & final dir
            race_parent = root / "race_p"
            race_final = race_parent / "final"
            real_mkdir = os.mkdir

            def racing_mkdir(p: str, mode: int = 0o777) -> None:
                real_mkdir(p, 0o700)
                raise FileExistsError(errno.EEXIST, "raced", p)

            with mock.patch.object(private_fs.os, "mkdir", side_effect=racing_mkdir):
                private_fs.mkdir_private(race_final, parents=True, exist_ok=True)
            private_fs.verify_private_dir(race_final)

            race_no_ok = root / "race_no_ok"
            with mock.patch.object(private_fs.os, "mkdir", side_effect=racing_mkdir):
                with self.assertRaises(FileExistsError):
                    private_fs.mkdir_private(race_no_ok, exist_ok=False)

    def test_create_private_exclusive_fd_posix_and_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            p = root / "secret.bin"

            # Works even under restrictive/broad umask
            prev_umask = os.umask(0o000)
            try:
                fd = private_fs.create_private_exclusive_fd(p)
                try:
                    self.assertFalse(os.get_inheritable(fd))
                    os.write(fd, b"top-secret")
                    self.assertEqual(stat.S_IMODE(os.fstat(fd).st_mode), 0o600)
                finally:
                    os.close(fd)
            finally:
                os.umask(prev_umask)
            self.assertEqual(p.read_bytes(), b"top-secret")

            # Existing file or dangling symlink -> FileExistsError
            with self.assertRaises(FileExistsError):
                private_fs.create_private_exclusive_fd(p)
            dangling = root / "dangling"
            dangling.symlink_to(root / "never_create")
            with self.assertRaises(FileExistsError):
                private_fs.create_private_exclusive_fd(dangling)
            self.assertFalse((root / "never_create").exists())

            # Trailing slash / directory name rejected
            with self.assertRaises(private_fs.UnsafeTargetError) as ctx_dir:
                private_fs.create_private_exclusive_fd(str(root / "sub") + "/")
            self.assertEqual(ctx_dir.exception.errno, errno.EISDIR)

            # Filesystem ignored mode (wide 0o644 or non-0o600 like 0o700/0o400)
            # -> closes fd, unlinks file, raises ENOTSUP
            euid = os.geteuid()
            real_open = os.open
            for bad_file_mode in (stat.S_IFREG | 0o644, stat.S_IFREG | 0o700, stat.S_IFREG | 0o400):
                ignored = root / f"ignored_{bad_file_mode:o}.bin"
                opened_fds: list[int] = []

                def tracking_open(path: str, flags: int, *args: int) -> int:
                    fd_val = real_open(path, flags, *args)
                    opened_fds.append(fd_val)
                    return fd_val

                with mock.patch.object(private_fs.os, "open", side_effect=tracking_open):
                    with mock.patch.object(
                        private_fs.os,
                        "fstat",
                        return_value=SimpleNamespace(st_mode=bad_file_mode, st_uid=euid),
                    ):
                        with self.assertRaises(OSError) as ctx_ns:
                            private_fs.create_private_exclusive_fd(ignored)
                self.assertEqual(ctx_ns.exception.errno, private_fs._ENOTSUP)
                self.assertFalse(ignored.exists())
                self.assertEqual(len(opened_fds), 1)
                with self.assertRaises(OSError) as fd_ctx:
                    os.fstat(opened_fds[0])
                self.assertEqual(fd_ctx.exception.errno, errno.EBADF)

            # Created file owned by another UID (e.g. fixed-UID VFAT mount with 0o600)
            # -> closes fd, unlinks file, raises UnsafeTargetError(EPERM); atomic write writes nothing
            foreign_f = root / "foreign_created.bin"
            opened_fds = []

            def tracking_open_uid(path: str, flags: int, *args: int) -> int:
                fd_val = real_open(path, flags, *args)
                opened_fds.append(fd_val)
                return fd_val

            with mock.patch.object(private_fs.os, "open", side_effect=tracking_open_uid):
                with mock.patch.object(
                    private_fs.os,
                    "fstat",
                    return_value=SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=euid + 1),
                ):
                    with self.assertRaises(private_fs.UnsafeTargetError) as ctx_uid:
                        private_fs.create_private_exclusive_fd(foreign_f)
            self.assertEqual(ctx_uid.exception.errno, errno.EPERM)
            self.assertFalse(foreign_f.exists())
            self.assertEqual(len(opened_fds), 1)
            with self.assertRaises(OSError) as fd_ctx:
                os.fstat(opened_fds[0])
            self.assertEqual(fd_ctx.exception.errno, errno.EBADF)

            # atomic_write_private_bytes also rejects foreign-UID temp file without writing bytes
            preserved = root / "preserved.bin"
            preserved.write_bytes(b"original-secret")
            os.chmod(preserved, 0o600)
            write_spy = mock.Mock(side_effect=AssertionError("os.write must not run on foreign-UID fd"))
            with mock.patch.object(
                private_fs.os,
                "fstat",
                return_value=SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=euid + 1),
            ):
                with mock.patch.object(atomic_io.os, "write", write_spy):
                    with self.assertRaises(private_fs.UnsafeTargetError) as ctx_aw_uid:
                        private_fs.atomic_write_private_bytes(preserved, b"new-secret", dir_sync=False)
            self.assertEqual(ctx_aw_uid.exception.errno, errno.EPERM)
            write_spy.assert_not_called()
            self.assertEqual(preserved.read_bytes(), b"original-secret")
            self.assertEqual([p.name for p in root.glob(".pyzk.*")], [])

            # Non-regular fstat -> closes fd, unlinks, raises UnsafeTargetError(EINVAL)
            non_reg = root / "non_reg.bin"
            with mock.patch.object(
                private_fs.os,
                "fstat",
                return_value=SimpleNamespace(st_mode=stat.S_IFIFO | 0o600, st_uid=euid),
            ):
                with self.assertRaises(private_fs.UnsafeTargetError) as ctx_nr:
                    private_fs.create_private_exclusive_fd(non_reg)
            self.assertEqual(ctx_nr.exception.errno, errno.EINVAL)
            self.assertFalse(non_reg.exists())

            # Concurrent CWD change during create_private_exclusive_fd failure cleanup unlinks ONLY
            # dir_a/token and never deletes pre-existing dir_b/token.
            dir_a = root / "excl_cwd_a"
            dir_b = root / "excl_cwd_b"
            dir_a.mkdir()
            dir_b.mkdir()
            other_token = dir_b / "token"
            other_token.write_bytes(b"keep-b")
            old_cwd = os.getcwd()
            os.chdir(dir_a)
            try:
                def chdir_and_foreign_fstat(_fd: int) -> Any:
                    os.chdir(dir_b)
                    return SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=euid + 1)

                with mock.patch.object(private_fs.os, "fstat", side_effect=chdir_and_foreign_fstat):
                    with self.assertRaises(private_fs.UnsafeTargetError) as ctx_cwd_excl:
                        private_fs.create_private_exclusive_fd("token")
            finally:
                os.chdir(old_cwd)
            self.assertEqual(ctx_cwd_excl.exception.errno, errno.EPERM)
            self.assertFalse((dir_a / "token").exists())
            self.assertEqual(other_token.read_bytes(), b"keep-b")

            # Concurrent CWD change during chmod_private between lstat and os.open updates ONLY
            # dir_a/item.txt and leaves dir_b/item.txt untouched.
            item_a = dir_a / "item.txt"
            item_b = dir_b / "item.txt"
            item_a.write_bytes(b"a")
            item_b.write_bytes(b"b")
            os.chmod(item_a, 0o644)
            os.chmod(item_b, 0o644)
            real_lstat = os.lstat
            switched_chmod = False

            def lstat_then_chdir(p: str) -> os.stat_result:
                nonlocal switched_chmod
                st_res = real_lstat(p)
                if not switched_chmod:
                    switched_chmod = True
                    os.chdir(dir_b)
                return st_res

            os.chdir(dir_a)
            try:
                with mock.patch.object(private_fs.os, "lstat", side_effect=lstat_then_chdir):
                    private_fs.chmod_private("item.txt")
            finally:
                os.chdir(old_cwd)
            self.assertTrue(switched_chmod)
            self.assertEqual(stat.S_IMODE(item_a.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(item_b.stat().st_mode), 0o644)

    def test_atomic_write_private_bytes_and_text_posix(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            os.chmod(root, 0o755)
            target = root / "token.json"

            private_fs.atomic_write_private_bytes(target, b'{"a": 1}\n')
            self.assertEqual(target.read_bytes(), b'{"a": 1}\n')
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
            # Broad parent directory permissions MUST remain untouched
            self.assertEqual(stat.S_IMODE(root.stat().st_mode), 0o755)

            # Text with encoding, errors, newline, dir_sync=False
            txt = root / "note.txt"
            private_fs.atomic_write_private_text(txt, "line1\nline2\n", newline="\r\n", dir_sync=False)
            self.assertEqual(txt.read_bytes(), b"line1\r\nline2\r\n")
            self.assertEqual(stat.S_IMODE(txt.stat().st_mode), 0o600)

            private_fs.atomic_write_private_text(txt, "a\nb", newline="\r")
            self.assertEqual(txt.read_bytes(), b"a\rb")

            private_fs.atomic_write_private_text(txt, "a\nb", newline="")
            self.assertEqual(txt.read_bytes(), b"a\nb")

            private_fs.atomic_write_private_text(txt, "caf\u00e9 \u4e2d", encoding="ascii", errors="replace")
            self.assertEqual(txt.read_bytes(), b"caf? ?")

            # Validation errors
            with self.assertRaises(TypeError):
                private_fs.atomic_write_private_text(txt, b"bytes")  # type: ignore[arg-type]
            with self.assertRaises(TypeError):
                private_fs.atomic_write_private_text(txt, "hi", newline=123)  # type: ignore[arg-type]
            with self.assertRaises(ValueError):
                private_fs.atomic_write_private_text(txt, "hi", newline="bad")

            # KeyboardInterrupt during write cleans up temp file, closes fd, preserves original
            opened_fds: list[int] = []
            real_open = os.open

            def tracking_open(path: str, flags: int, *args: int) -> int:
                fd_val = real_open(path, flags, *args)
                opened_fds.append(fd_val)
                return fd_val

            with mock.patch.object(private_fs.os, "open", side_effect=tracking_open):
                with mock.patch.object(atomic_io.os, "write", side_effect=KeyboardInterrupt):
                    with self.assertRaises(KeyboardInterrupt):
                        private_fs.atomic_write_private_bytes(target, b"interrupted", dir_sync=False)
            self.assertEqual(target.read_bytes(), b'{"a": 1}\n')
            self.assertEqual(len(opened_fds), 1)
            with self.assertRaises(OSError) as fd_ctx:
                os.fstat(opened_fds[0])
            self.assertEqual(fd_ctx.exception.errno, errno.EBADF)
            self.assertEqual(sorted(p.name for p in root.iterdir()), ["note.txt", "token.json"])

            # Concurrent CWD change during atomic_write_private_bytes writes and replaces ONLY
            # dir_a/token (leaving dir_b/token untouched with no leftover temp files).
            dir_a = root / "awp_cwd_a"
            dir_b = root / "awp_cwd_b"
            dir_a.mkdir()
            dir_b.mkdir()
            tok_a = dir_a / "token"
            tok_b = dir_b / "token"
            tok_a.write_bytes(b"old-a")
            tok_b.write_bytes(b"old-b")
            os.chmod(tok_b, 0o644)
            old_cwd = os.getcwd()
            real_create_fd = private_fs.create_private_exclusive_fd
            switched_awp = False

            def chdir_before_tmp_create(tmp_p: str) -> int:
                nonlocal switched_awp
                if not switched_awp:
                    switched_awp = True
                    os.chdir(dir_b)
                return real_create_fd(tmp_p)

            os.chdir(dir_a)
            try:
                with mock.patch.object(
                    private_fs, "create_private_exclusive_fd", side_effect=chdir_before_tmp_create
                ):
                    private_fs.atomic_write_private_bytes("token", b"new-a")
            finally:
                os.chdir(old_cwd)
            self.assertTrue(switched_awp)
            self.assertEqual(tok_a.read_bytes(), b"new-a")
            self.assertEqual(stat.S_IMODE(tok_a.stat().st_mode), 0o600)
            self.assertEqual(tok_b.read_bytes(), b"old-b")
            self.assertEqual(stat.S_IMODE(tok_b.stat().st_mode), 0o644)
            self.assertEqual([p.name for p in dir_a.iterdir()], ["token"])
            self.assertEqual([p.name for p in dir_b.iterdir()], ["token"])


class TestPrivateFsWindowsMocked(unittest.TestCase):
    def test_load_win32_security_api_configures_dlls_structs_and_caches(self) -> None:
        fake_kernel32 = SimpleNamespace(
            GetCurrentProcess=SimpleNamespace(),
            CloseHandle=SimpleNamespace(),
            LocalFree=SimpleNamespace(),
            CreateFileW=SimpleNamespace(),
            CreateDirectoryW=SimpleNamespace(),
            GetFileType=SimpleNamespace(),
            GetFileInformationByHandleEx=SimpleNamespace(),
            GetVolumeInformationByHandleW=SimpleNamespace(),
        )
        fake_advapi32 = SimpleNamespace(
            OpenProcessToken=SimpleNamespace(),
            GetTokenInformation=SimpleNamespace(),
            ConvertSidToStringSidW=SimpleNamespace(),
            ConvertStringSecurityDescriptorToSecurityDescriptorW=SimpleNamespace(),
            GetSecurityDescriptorControl=SimpleNamespace(),
            GetSecurityDescriptorDacl=SimpleNamespace(),
            GetSecurityInfo=SimpleNamespace(),
            SetSecurityInfo=SimpleNamespace(),
            GetAclInformation=SimpleNamespace(),
            GetAce=SimpleNamespace(),
        )

        def fake_windll(name: str, *, use_last_error: bool = False) -> Any:
            self.assertTrue(use_last_error)
            if name == "kernel32":
                return fake_kernel32
            if name == "advapi32":
                return fake_advapi32
            raise AssertionError(f"Unexpected DLL: {name}")

        windll_mock = mock.Mock(side_effect=fake_windll)
        fake_msvcrt = SimpleNamespace(open_osfhandle=mock.Mock())
        fake_get_last_error = mock.Mock(return_value=0)
        fake_set_last_error = mock.Mock()
        fake_win_error = mock.Mock()

        prev_backend = private_fs._WIN32_API
        private_fs._WIN32_API = None
        try:
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.dict(sys.modules, {"msvcrt": fake_msvcrt}))
                stack.enter_context(mock.patch.object(ctypes, "WinDLL", windll_mock, create=True))
                stack.enter_context(
                    mock.patch.object(ctypes, "get_last_error", fake_get_last_error, create=True)
                )
                stack.enter_context(
                    mock.patch.object(ctypes, "set_last_error", fake_set_last_error, create=True)
                )
                stack.enter_context(
                    mock.patch.object(ctypes, "WinError", fake_win_error, create=True)
                )
                api1 = private_fs._load_win32_security_api()
                api2 = private_fs._load_win32_security_api()

            self.assertIs(api1, api2)
            self.assertEqual(
                windll_mock.call_args_list,
                [
                    mock.call("kernel32", use_last_error=True),
                    mock.call("advapi32", use_last_error=True),
                ],
            )
            ptr_size = ctypes.sizeof(ctypes.c_void_p)
            sa_cls = api1.security_attributes_cls
            self.assertEqual(ctypes.sizeof(sa_cls), 3 * ptr_size)
            self.assertEqual(sa_cls.nLength.offset, 0)
            self.assertEqual(sa_cls.lpSecurityDescriptor.offset, ptr_size)
            self.assertEqual(sa_cls.bInheritHandle.offset, 2 * ptr_size)

            tu_cls = api1.token_user_cls
            self.assertEqual(ctypes.sizeof(tu_cls), 2 * ptr_size)
            to_cls = api1.token_owner_cls
            self.assertEqual(ctypes.sizeof(to_cls), ptr_size)
            self.assertEqual(to_cls.Owner.offset, 0)
            self.assertEqual(ctypes.sizeof(api1.acl_size_info_cls), 12)
            self.assertEqual(ctypes.sizeof(api1.file_attr_tag_info_cls), 8)

            self.assertEqual(fake_kernel32.GetCurrentProcess.argtypes, [])
            self.assertIs(fake_kernel32.GetCurrentProcess.restype, ctypes.c_void_p)
            self.assertEqual(fake_kernel32.CloseHandle.argtypes, [ctypes.c_void_p])
            self.assertIs(fake_kernel32.CloseHandle.restype, ctypes.c_int)
            self.assertEqual(fake_kernel32.LocalFree.argtypes, [ctypes.c_void_p])
            self.assertIs(fake_kernel32.LocalFree.restype, ctypes.c_void_p)
            self.assertEqual(
                fake_kernel32.CreateFileW.argtypes,
                [
                    ctypes.c_wchar_p,
                    ctypes.c_uint32,
                    ctypes.c_uint32,
                    ctypes.POINTER(sa_cls),
                    ctypes.c_uint32,
                    ctypes.c_uint32,
                    ctypes.c_void_p,
                ],
            )
            self.assertIs(fake_kernel32.CreateFileW.restype, ctypes.c_void_p)
            self.assertEqual(
                fake_kernel32.CreateDirectoryW.argtypes,
                [ctypes.c_wchar_p, ctypes.POINTER(sa_cls)],
            )
            self.assertIs(fake_kernel32.CreateDirectoryW.restype, ctypes.c_int)
            self.assertEqual(fake_kernel32.GetFileType.argtypes, [ctypes.c_void_p])
            self.assertIs(fake_kernel32.GetFileType.restype, ctypes.c_uint32)
            self.assertEqual(
                fake_kernel32.GetFileInformationByHandleEx.argtypes,
                [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32],
            )
            self.assertEqual(len(fake_kernel32.GetVolumeInformationByHandleW.argtypes), 8)
            self.assertEqual(len(fake_advapi32.GetSecurityInfo.argtypes), 8)
            self.assertIs(fake_advapi32.GetSecurityInfo.restype, ctypes.c_uint32)
            self.assertEqual(len(fake_advapi32.SetSecurityInfo.argtypes), 7)
            self.assertIs(fake_advapi32.SetSecurityInfo.restype, ctypes.c_uint32)
            self.assertIs(api1.open_osfhandle, fake_msvcrt.open_osfhandle)
        finally:
            private_fs._WIN32_API = prev_backend

    def test_windows_is_reparse_link_name_surrogate_vs_cloud_placeholder(self) -> None:
        with mock.patch.object(private_fs.os, "name", "nt"):
            self.assertTrue(
                private_fs.is_reparse_link(
                    SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_reparse_tag=0)  # type: ignore[arg-type]
                )
            )
            for link_tag in (0xA000000C, 0xA0000003, 0xA000001D):
                self.assertTrue(
                    private_fs.is_reparse_link(
                        SimpleNamespace(
                            st_mode=stat.S_IFDIR | 0o755,
                            st_file_attributes=0x410,
                            st_reparse_tag=link_tag,
                        )  # type: ignore[arg-type]
                    )
                )
            # OneDrive cloud placeholders (non-surrogate) are allowed
            for cloud_tag in (0x9000001A, 0x9000101A, 0x80000013, 0):
                self.assertFalse(
                    private_fs.is_reparse_link(
                        SimpleNamespace(
                            st_mode=stat.S_IFREG | 0o600,
                            st_file_attributes=0x420,
                            st_reparse_tag=cloud_tag,
                        )  # type: ignore[arg-type]
                    )
                )
            # Non-reparse st_file_attributes returns False even with stale tag bits
            self.assertFalse(
                private_fs.is_reparse_link(
                    SimpleNamespace(
                        st_mode=stat.S_IFREG | 0o600,
                        st_file_attributes=0x20,
                        st_reparse_tag=0xA000000C,
                    )  # type: ignore[arg-type]
                )
            )

    def test_windows_is_owned_by_current_user_strict_token_user_and_errors(self) -> None:
        user_sid = "S-1-5-21-100-200-1001"
        specs = {
            r"C:\ok.txt": {"owner": user_sid, "attrs": private_fs._FILE_ATTRIBUTE_NORMAL},
            r"C:\ba_owned.txt": {"owner": "S-1-5-32-544", "attrs": private_fs._FILE_ATTRIBUTE_NORMAL},
            r"C:\other_user.txt": {
                "owner": "S-1-5-21-100-200-1002",
                "attrs": private_fs._FILE_ATTRIBUTE_NORMAL,
            },
            r"C:\junc": {
                "owner": user_sid,
                "attrs": private_fs._FILE_ATTRIBUTE_DIRECTORY | private_fs._FILE_ATTRIBUTE_REPARSE_POINT,
                "reparse_tag": 0xA0000003,
            },
            r"C:\dev": {"owner": user_sid, "attrs": private_fs._FILE_ATTRIBUTE_DEVICE},
            r"C:\pipe": {"owner": user_sid, "file_type": 3},
            r"C:\sec_fail": {"owner": user_sid, "get_sec_info_rc": 5},
        }
        api, state = _make_fake_win32_api(user_sid=user_sid, path_specs=specs)
        with _patch_win32_env(api):
            self.assertTrue(private_fs.is_owned_by_current_user(r"C:\ok.txt"))
            # Under non-elevated default (TokenOwner == TokenUser), rejects Administrators group ownership
            self.assertFalse(private_fs.is_owned_by_current_user(r"C:\ba_owned.txt"))
            self.assertFalse(private_fs.is_owned_by_current_user(r"C:\other_user.txt"))
            self.assertFalse(private_fs.is_owned_by_current_user(r"C:\junc"))
            self.assertTrue(private_fs.is_owned_by_current_user(r"C:\junc", follow_symlinks=True))
            self.assertFalse(private_fs.is_owned_by_current_user(r"C:\ok.txt\\"))
            self.assertFalse(private_fs.is_owned_by_current_user(r"C:\dev"))
            self.assertFalse(private_fs.is_owned_by_current_user(r"C:\pipe"))
            self.assertFalse(private_fs.is_owned_by_current_user(r"C:\sec_fail"))
            self.assertFalse(private_fs.is_owned_by_current_user(r"C:\missing"))
            self.assertFalse(private_fs.is_owned_by_current_user(r"C:\ok.txt:ads"))
            self.assertFalse(private_fs.is_owned_by_current_user(r"C:\CON"))
        self.assertEqual(state["open_handles"], {})
        self.assertEqual(state["live_allocs"], {})

        # Token & SID conversion error branches all fail closed with clean resource release
        for bad_kwargs in (
            {"open_process_token_err": 5},
            {"get_token_info_first_ok": True},
            {"get_token_info_first_err": 5},
            {"get_token_info_first_needed": 0},
            {"get_token_info_first_needed": 1},
            {"get_token_info_second_err": 87},
            {"token_user_sid_null": True},
            {"get_token_owner_first_ok": True},
            {"get_token_owner_first_err": 5},
            {"get_token_owner_first_needed": 0},
            {"get_token_owner_first_needed": 1},
            {"get_token_owner_second_err": 87},
            {"token_owner_sid_null": True},
            {"convert_sid_fail_for": {user_sid}},
            {"token_owner_sid": "S-1-5-32-544", "convert_sid_fail_for": {"S-1-5-32-544"}},
            {"convert_sid_returns_null": True},
            {"get_file_info_fail": True},
        ):
            bad_api, bad_state = _make_fake_win32_api(
                user_sid=user_sid, path_specs=specs, **bad_kwargs  # type: ignore[arg-type]
            )
            with _patch_win32_env(bad_api):
                self.assertFalse(private_fs.is_owned_by_current_user(r"C:\ok.txt"), msg=str(bad_kwargs))
            self.assertEqual(bad_state["open_handles"], {}, msg=str(bad_kwargs))
            self.assertEqual(bad_state["live_allocs"], {}, msg=str(bad_kwargs))

    def test_windows_token_owner_elevation_boundaries_and_creation_sddl(self) -> None:
        user_sid = "S-1-5-21-100-200-1001"
        foreign_sid = "S-1-5-21-9-9-9-1002"
        users_group_sid = "S-1-5-32-545"
        ba_sid = "S-1-5-32-544"
        sy_sid = "S-1-5-18"
        good_file_aces = [(0, 0, user_sid), (0, 0, sy_sid), (0, 0, ba_sid)]
        good_dir_aces = [(0, 3, user_sid), (0, 3, sy_sid), (0, 3, ba_sid)]

        def make_specs() -> dict[str, dict[str, Any]]:
            return {
                r"C:\user_file.txt": {
                    "owner": user_sid,
                    "attrs": private_fs._FILE_ATTRIBUTE_NORMAL,
                    "aces": good_file_aces,
                },
                r"C:\user_dir": {
                    "owner": user_sid,
                    "attrs": private_fs._FILE_ATTRIBUTE_DIRECTORY,
                    "aces": good_dir_aces,
                },
                r"C:\ba_file.txt": {
                    "owner": ba_sid,
                    "attrs": private_fs._FILE_ATTRIBUTE_NORMAL,
                    "aces": good_file_aces,
                },
                r"C:\ba_dir": {
                    "owner": ba_sid,
                    "attrs": private_fs._FILE_ATTRIBUTE_DIRECTORY,
                    "aces": good_dir_aces,
                },
                r"C:\sy_file.txt": {
                    "owner": sy_sid,
                    "attrs": private_fs._FILE_ATTRIBUTE_NORMAL,
                    "aces": good_file_aces,
                },
                r"C:\sy_dir": {
                    "owner": sy_sid,
                    "attrs": private_fs._FILE_ATTRIBUTE_DIRECTORY,
                    "aces": good_dir_aces,
                },
                r"C:\foreign_file.txt": {
                    "owner": foreign_sid,
                    "attrs": private_fs._FILE_ATTRIBUTE_NORMAL,
                    "aces": good_file_aces,
                },
                r"C:\foreign_dir": {
                    "owner": foreign_sid,
                    "attrs": private_fs._FILE_ATTRIBUTE_DIRECTORY,
                    "aces": good_dir_aces,
                },
                r"C:\users_grp_file.txt": {
                    "owner": users_group_sid,
                    "attrs": private_fs._FILE_ATTRIBUTE_NORMAL,
                    "aces": good_file_aces,
                },
                r"C:\users_grp_dir": {
                    "owner": users_group_sid,
                    "attrs": private_fs._FILE_ATTRIBUTE_DIRECTORY,
                    "aces": good_dir_aces,
                },
            }

        # 1. Non-elevated (TokenOwner == TokenUser): strictly rejects BUILTIN\Administrators
        ne_api, ne_state = _make_fake_win32_api(
            user_sid=user_sid, token_owner_sid=user_sid, path_specs=make_specs()
        )
        with _patch_win32_env(ne_api):
            self.assertTrue(private_fs.is_owned_by_current_user(r"C:\user_file.txt"))
            self.assertTrue(private_fs.is_private_path(r"C:\user_file.txt"))
            private_fs.verify_private_dir(r"C:\user_dir")
            private_fs.chmod_private(r"C:\user_file.txt")

            for rejected_file, rejected_dir in (
                (r"C:\ba_file.txt", r"C:\ba_dir"),
                (r"C:\sy_file.txt", r"C:\sy_dir"),
                (r"C:\foreign_file.txt", r"C:\foreign_dir"),
            ):
                self.assertFalse(private_fs.is_owned_by_current_user(rejected_file), msg=rejected_file)
                self.assertFalse(private_fs.is_private_path(rejected_file), msg=rejected_file)
                with self.assertRaises(private_fs.UnsafeTargetError) as ctx_v:
                    private_fs.verify_private_dir(rejected_dir)
                self.assertEqual(ctx_v.exception.errno, errno.EPERM, msg=rejected_dir)
                with self.assertRaises(private_fs.UnsafeTargetError) as ctx_c:
                    private_fs.chmod_private(rejected_file)
                self.assertEqual(ctx_c.exception.errno, errno.EPERM, msg=rejected_file)
        self.assertEqual(ne_state["open_handles"], {})
        self.assertEqual(ne_state["live_allocs"], {})

        # 2. Elevated administrator (TokenOwner == BUILTIN\Administrators):
        #    accepts TokenUser and BUILTIN\Administrators, still rejects foreign user & LOCAL SYSTEM
        admin_api, admin_state = _make_fake_win32_api(
            user_sid=user_sid, token_owner_sid=ba_sid, path_specs=make_specs()
        )
        with _patch_win32_env(admin_api):
            for ok_file, ok_dir in (
                (r"C:\user_file.txt", r"C:\user_dir"),
                (r"C:\ba_file.txt", r"C:\ba_dir"),
            ):
                self.assertTrue(private_fs.is_owned_by_current_user(ok_file), msg=ok_file)
                self.assertTrue(private_fs.is_private_path(ok_file), msg=ok_file)
                private_fs.verify_private_dir(ok_dir)
                private_fs.chmod_private(ok_dir)

            # chmod_private still applies protected DACL for TokenUser and does not rewrite owner
            self.assertEqual(len(admin_state["set_security_calls"]), 2)
            for call in admin_state["set_security_calls"]:
                self.assertEqual(call["sddl"], private_fs._win32_private_sddl(user_sid, is_dir=True))
                self.assertIsNone(call["owner"])

            for rejected_file, rejected_dir in (
                (r"C:\foreign_file.txt", r"C:\foreign_dir"),
                (r"C:\sy_file.txt", r"C:\sy_dir"),
            ):
                self.assertFalse(private_fs.is_owned_by_current_user(rejected_file), msg=rejected_file)
                self.assertFalse(private_fs.is_private_path(rejected_file), msg=rejected_file)
                with self.assertRaises(private_fs.UnsafeTargetError) as ctx_v:
                    private_fs.verify_private_dir(rejected_dir)
                self.assertEqual(ctx_v.exception.errno, errno.EPERM, msg=rejected_dir)
                with self.assertRaises(private_fs.UnsafeTargetError) as ctx_c:
                    private_fs.chmod_private(rejected_file)
                self.assertEqual(ctx_c.exception.errno, errno.EPERM, msg=rejected_file)

            # Newly created private dirs/files under elevated admin still carry explicit O:<user_sid>
            # (construct paths with os.path.join while os.name is patched to "nt")
            with tempfile.TemporaryDirectory() as tmp:
                priv_sub = os.path.join(tmp, "elev_priv_dir")
                private_fs.mkdir_private(priv_sub)
                self.assertEqual(
                    admin_state["create_dir_calls"][-1]["sddl"],
                    private_fs._win32_private_sddl(user_sid, is_dir=True),
                )
                priv_f = os.path.join(priv_sub, "secret.bin")
                fd = private_fs.create_private_exclusive_fd(priv_f)
                os.close(fd)
                new_calls = [
                    c
                    for c in admin_state["create_file_calls"]
                    if c["disposition"] == private_fs._CREATE_NEW
                ]
                self.assertEqual(len(new_calls), 1)
                self.assertEqual(
                    new_calls[-1]["sa"]["sddl"],
                    private_fs._win32_private_sddl(user_sid, is_dir=False),
                )
                before_atomic_new_calls = len(new_calls)
                atom_f = os.path.join(priv_sub, "atomic.bin")
                private_fs.atomic_write_private_bytes(atom_f, b"elevated-secret")
                new_calls = [
                    c
                    for c in admin_state["create_file_calls"]
                    if c["disposition"] == private_fs._CREATE_NEW
                ]
                self.assertEqual(len(new_calls), before_atomic_new_calls + 1)
                self.assertEqual(
                    new_calls[-1]["sa"]["sddl"],
                    private_fs._win32_private_sddl(user_sid, is_dir=False),
                )
        self.assertEqual(admin_state["open_handles"], {})
        self.assertEqual(admin_state["live_allocs"], {})

        # 3. Elevated LOCAL SYSTEM (TokenOwner == S-1-5-18): accepts TokenUser and LOCAL SYSTEM only
        sys_api, sys_state = _make_fake_win32_api(
            user_sid=user_sid, token_owner_sid=sy_sid, path_specs=make_specs()
        )
        with _patch_win32_env(sys_api):
            for ok_file, ok_dir in (
                (r"C:\user_file.txt", r"C:\user_dir"),
                (r"C:\sy_file.txt", r"C:\sy_dir"),
            ):
                self.assertTrue(private_fs.is_owned_by_current_user(ok_file), msg=ok_file)
                self.assertTrue(private_fs.is_private_path(ok_file), msg=ok_file)
                private_fs.verify_private_dir(ok_dir)
                private_fs.chmod_private(ok_file)

            for rejected_file, rejected_dir in (
                (r"C:\ba_file.txt", r"C:\ba_dir"),
                (r"C:\foreign_file.txt", r"C:\foreign_dir"),
            ):
                self.assertFalse(private_fs.is_owned_by_current_user(rejected_file), msg=rejected_file)
                self.assertFalse(private_fs.is_private_path(rejected_file), msg=rejected_file)
                with self.assertRaises(private_fs.UnsafeTargetError) as ctx_v:
                    private_fs.verify_private_dir(rejected_dir)
                self.assertEqual(ctx_v.exception.errno, errno.EPERM, msg=rejected_dir)
                with self.assertRaises(private_fs.UnsafeTargetError) as ctx_c:
                    private_fs.chmod_private(rejected_file)
                self.assertEqual(ctx_c.exception.errno, errno.EPERM, msg=rejected_file)
        self.assertEqual(sys_state["open_handles"], {})
        self.assertEqual(sys_state["live_allocs"], {})

        # 4. Unusual low-privileged group TokenOwner (e.g. BUILTIN\Users S-1-5-32-545): fail-closed
        low_api, low_state = _make_fake_win32_api(
            user_sid=user_sid, token_owner_sid=users_group_sid, path_specs=make_specs()
        )
        with _patch_win32_env(low_api):
            self.assertTrue(private_fs.is_owned_by_current_user(r"C:\user_file.txt"))
            self.assertTrue(private_fs.is_private_path(r"C:\user_file.txt"))
            self.assertFalse(private_fs.is_owned_by_current_user(r"C:\users_grp_file.txt"))
            self.assertFalse(private_fs.is_private_path(r"C:\users_grp_file.txt"))
            with self.assertRaises(private_fs.UnsafeTargetError) as ctx_v:
                private_fs.verify_private_dir(r"C:\users_grp_dir")
            self.assertEqual(ctx_v.exception.errno, errno.EPERM)
            with self.assertRaises(private_fs.UnsafeTargetError) as ctx_c:
                private_fs.chmod_private(r"C:\users_grp_file.txt")
            self.assertEqual(ctx_c.exception.errno, errno.EPERM)
        self.assertEqual(low_state["open_handles"], {})
        self.assertEqual(low_state["live_allocs"], {})

        # 5. GetTokenInformation(TokenOwner) error paths fail closed across APIs with zero leaks
        for bad_kwargs in (
            {"get_token_owner_first_ok": True},
            {"get_token_owner_first_err": 5},
            {"get_token_owner_first_needed": 0},
            {"get_token_owner_first_needed": 1},
            {"get_token_owner_second_err": 87},
            {"token_owner_sid_null": True},
            {"token_owner_sid": ba_sid, "convert_sid_fail_for": {ba_sid}},
        ):
            err_api, err_state = _make_fake_win32_api(
                user_sid=user_sid, path_specs=make_specs(), **bad_kwargs  # type: ignore[arg-type]
            )
            with _patch_win32_env(err_api):
                self.assertFalse(
                    private_fs.is_owned_by_current_user(r"C:\user_file.txt"), msg=str(bad_kwargs)
                )
                self.assertFalse(
                    private_fs.is_private_path(r"C:\user_file.txt"), msg=str(bad_kwargs)
                )
                with self.assertRaises(OSError, msg=str(bad_kwargs)):
                    private_fs.verify_private_dir(r"C:\user_dir")
                with self.assertRaises(OSError, msg=str(bad_kwargs)):
                    private_fs.chmod_private(r"C:\user_file.txt")
            self.assertEqual(err_state["open_handles"], {}, msg=str(bad_kwargs))
            self.assertEqual(err_state["live_allocs"], {}, msg=str(bad_kwargs))

    def test_windows_is_private_path_dacl_audit_matrix(self) -> None:
        user_sid = "S-1-5-21-100-200-1001"
        good_aces = [
            (0, 0, user_sid),
            (0, 0, "S-1-5-18"),
            (0, 0, "S-1-5-32-544"),
            (1, 0, "S-1-5-32-545"),  # ACCESS_DENIED_ACE skipped
        ]
        # Malformed ACE payloads (intentionally paired with valid user_sid at addr+8 to prove
        # bounds checks reject them BEFORE ConvertSidToStringSidW is ever invoked!)
        trunc_hdr_ace = (b"\x00\x00\x03\x00", user_sid)
        short_ace = (b"\x00\x00\x0c\x00" + b"\x00" * 8, user_sid)  # ace_size = 12 < 16
        unaligned_ace = (
            _pack_ace_bytes(
                ace_type=0,
                ace_flags=0,
                mask=0x1F01FF,
                sid_bytes=_pack_sid_bytes(),
                size_override=34,
            )
            + b"\x00\x00",
            user_sid,
        )
        bad_flags_ace = (
            _pack_ace_bytes(ace_type=0, ace_flags=0x40, mask=0x1F01FF, sid_bytes=_pack_sid_bytes()),
            user_sid,
        )
        unknown_type_ace = (
            _pack_ace_bytes(ace_type=5, ace_flags=0, mask=0x1F01FF, sid_bytes=_pack_sid_bytes()),
            user_sid,
        )
        bad_sid_rev_ace = (
            _pack_ace_bytes(
                ace_type=0, ace_flags=0, mask=0x1F01FF, sid_bytes=_pack_sid_bytes(revision=2)
            ),
            user_sid,
        )
        bad_sid_overflow_ace = (
            _pack_ace_bytes(
                ace_type=0,
                ace_flags=0,
                mask=0x1F01FF,
                sid_bytes=_pack_sid_bytes(sub_authorities=(21, 100), sub_auth_count_override=5),
            ),
            user_sid,
        )
        bad_deny_ace = (
            _pack_ace_bytes(
                ace_type=1, ace_flags=0, mask=0x1F01FF, sid_bytes=_pack_sid_bytes(revision=2)
            ),
            user_sid,
        )

        specs: dict[str, dict[str, Any]] = {
            r"C:\good.txt": {"owner": user_sid, "aces": good_aces},
            r"C:\empty_dacl.txt": {"owner": user_sid, "aces": []},
            r"C:\cloud_ok.txt": {
                "owner": user_sid,
                "attrs": private_fs._FILE_ATTRIBUTE_NORMAL | private_fs._FILE_ATTRIBUTE_REPARSE_POINT,
                "reparse_tag": 0x9000001A,
                "aces": good_aces,
            },
            r"C:\no_acls.txt": {"owner": user_sid, "persistent_acls": False, "aces": good_aces},
            r"C:\ba_owner.txt": {"owner": "S-1-5-32-544", "aces": good_aces},
            r"C:\unprotected.txt": {
                "owner": user_sid,
                "control": private_fs._SE_DACL_PRESENT,  # missing SE_DACL_PROTECTED
                "aces": good_aces,
            },
            r"C:\no_dacl_present.txt": {"owner": user_sid, "control": 0, "aces": good_aces},
            r"C:\null_dacl.txt": {"owner": user_sid, "null_dacl": True},
            r"C:\ctrl_fail.txt": {"owner": user_sid, "get_sd_ctrl_fail": True, "aces": good_aces},
            r"C:\acl_info_fail.txt": {"owner": user_sid, "get_acl_info_fail": True, "aces": good_aces},
            r"C:\acl_bytes_small.txt": {"owner": user_sid, "acl_bytes_in_use": 4, "aces": good_aces},
            r"C:\acl_bytes_under_hdr.txt": {
                "owner": user_sid,
                "acl_bytes_in_use": 10,  # only 2 bytes available (< 4 before reading ACE header)
                "aces": good_aces,
            },
            r"C:\acl_bytes_overflow.txt": {"owner": user_sid, "acl_bytes_in_use": 12, "aces": good_aces},
            r"C:\acl_bytes_trailing.txt": {
                "owner": user_sid,
                "acl_bytes_in_use": 12 + 4 * 32,  # 4 extra unconsumed trailing bytes
                "aces": good_aces,
            },
            r"C:\get_ace_fail.txt": {"owner": user_sid, "get_ace_fail_idx": 0, "aces": good_aces},
            r"C:\wide_users.txt": {
                "owner": user_sid,
                "aces": [(0, 0, user_sid), (0, 0, "S-1-5-32-545")],
            },
            r"C:\creator_owner_io.txt": {
                "owner": user_sid,
                "aces": [(0, 0x0B, "S-1-3-0")],  # OICIIO CREATOR OWNER -> fail-closed
            },
            r"C:\trunc_hdr.txt": {"owner": user_sid, "aces": [trunc_hdr_ace]},
            r"C:\short_ace.txt": {"owner": user_sid, "aces": [short_ace]},
            r"C:\unaligned_ace.txt": {"owner": user_sid, "aces": [unaligned_ace]},
            r"C:\bad_flags.txt": {"owner": user_sid, "aces": [bad_flags_ace]},
            r"C:\unknown_type.txt": {"owner": user_sid, "aces": [unknown_type_ace]},
            r"C:\bad_sid_rev.txt": {"owner": user_sid, "aces": [bad_sid_rev_ace]},
            r"C:\bad_sid_overflow.txt": {"owner": user_sid, "aces": [bad_sid_overflow_ace]},
            r"C:\bad_deny.txt": {"owner": user_sid, "aces": [bad_deny_ace]},
            r"C:\unmapped_sid.txt": {
                "owner": user_sid,
                "aces": [
                    (
                        _pack_ace_bytes(
                            ace_type=0, ace_flags=0, mask=0x1F01FF, sid_bytes=_pack_sid_bytes()
                        ),
                        None,
                    )
                ],
            },
            r"C:\junc": {
                "owner": user_sid,
                "attrs": private_fs._FILE_ATTRIBUTE_DIRECTORY | private_fs._FILE_ATTRIBUTE_REPARSE_POINT,
                "reparse_tag": 0xA0000003,
                "aces": good_aces,
            },
            r"C:\dev": {"owner": user_sid, "attrs": private_fs._FILE_ATTRIBUTE_DEVICE, "aces": good_aces},
            r"C:\sec_err.txt": {"owner": user_sid, "get_sec_info_rc": 5},
        }
        api, state = _make_fake_win32_api(user_sid=user_sid, path_specs=specs)
        with _patch_win32_env(api):
            self.assertTrue(private_fs.is_private_path(r"C:\good.txt"))
            self.assertTrue(private_fs.is_private_path(r"C:\empty_dacl.txt"))
            self.assertTrue(private_fs.is_private_path(r"C:\cloud_ok.txt"))

            # Pre-header remaining-bytes check rejects BEFORE calling GetAce
            state["get_ace_calls"] = 0
            self.assertFalse(private_fs.is_private_path(r"C:\acl_bytes_under_hdr.txt"))
            self.assertEqual(state["get_ace_calls"], 0)

            # Malformed ACE/SID cases MUST fail BEFORE calling ConvertSidToStringSidW on ACE SID
            # (only 3 calls per check: TokenUser SID + TokenOwner SID + owner SID)
            for malformed_path in (
                r"C:\trunc_hdr.txt",
                r"C:\short_ace.txt",
                r"C:\unaligned_ace.txt",
                r"C:\bad_flags.txt",
                r"C:\unknown_type.txt",
                r"C:\bad_sid_rev.txt",
                r"C:\bad_sid_overflow.txt",
                r"C:\bad_deny.txt",
            ):
                state["convert_sid_calls"].clear()
                self.assertFalse(private_fs.is_private_path(malformed_path), msg=malformed_path)
                self.assertEqual(
                    len(state["convert_sid_calls"]),
                    3,
                    msg=f"ConvertSidToStringSidW unexpectedly called for malformed ACE in {malformed_path}",
                )

            for bad_path in (
                r"C:\no_acls.txt",
                r"C:\ba_owner.txt",
                r"C:\unprotected.txt",
                r"C:\no_dacl_present.txt",
                r"C:\null_dacl.txt",
                r"C:\ctrl_fail.txt",
                r"C:\acl_info_fail.txt",
                r"C:\acl_bytes_small.txt",
                r"C:\acl_bytes_overflow.txt",
                r"C:\acl_bytes_trailing.txt",
                r"C:\get_ace_fail.txt",
                r"C:\wide_users.txt",
                r"C:\creator_owner_io.txt",
                r"C:\unmapped_sid.txt",
                r"C:\junc",
                r"C:\dev",
                r"C:\sec_err.txt",
                r"C:\good.txt\\",
                r"C:\missing.txt",
                r"C:\good.txt:ads",
                r"C:\NUL",
                "C:\\com\u00b9.txt",
            ):
                self.assertFalse(private_fs.is_private_path(bad_path), msg=bad_path)

        self.assertEqual(state["set_security_calls"], [])
        self.assertEqual(state["open_handles"], {})
        self.assertEqual(state["live_allocs"], {})

        # Volume info failure returns False
        vol_api, vol_state = _make_fake_win32_api(
            user_sid=user_sid, path_specs=specs, get_volume_info_fail=True
        )
        with _patch_win32_env(vol_api):
            self.assertFalse(private_fs.is_private_path(r"C:\good.txt"))
        self.assertEqual(vol_state["open_handles"], {})

    def test_windows_verify_private_dir_and_chmod_private(self) -> None:
        user_sid = "S-1-5-21-100-200-1001"
        good_dir_aces = [(0, 3, user_sid), (0, 3, "S-1-5-18"), (0, 3, "S-1-5-32-544")]
        specs: dict[str, dict[str, Any]] = {
            r"C:\priv_dir": {
                "owner": user_sid,
                "attrs": private_fs._FILE_ATTRIBUTE_DIRECTORY,
                "aces": good_dir_aces,
            },
            r"C:\wide_dir": {
                "owner": user_sid,
                "attrs": private_fs._FILE_ATTRIBUTE_DIRECTORY,
                "aces": [(0, 3, user_sid), (0, 3, "S-1-5-32-545")],
            },
            r"C:\file.txt": {
                "owner": user_sid,
                "attrs": private_fs._FILE_ATTRIBUTE_NORMAL,
                "aces": [(0, 0, user_sid)],
            },
            r"C:\junc": {
                "owner": user_sid,
                "attrs": private_fs._FILE_ATTRIBUTE_DIRECTORY | private_fs._FILE_ATTRIBUTE_REPARSE_POINT,
                "reparse_tag": 0xA0000003,
            },
            r"C:\dev": {"owner": user_sid, "attrs": private_fs._FILE_ATTRIBUTE_DEVICE},
            r"C:\fat_dir": {
                "owner": user_sid,
                "attrs": private_fs._FILE_ATTRIBUTE_DIRECTORY,
                "persistent_acls": False,
            },
            r"C:\foreign_ro": {
                "owner": "S-1-5-21-100-200-9999",
                "attrs": private_fs._FILE_ATTRIBUTE_NORMAL,
                "write_dac_err": 5,
            },
            r"C:\locked_own": {
                "owner": user_sid,
                "attrs": private_fs._FILE_ATTRIBUTE_NORMAL,
                "write_dac_err": 5,
            },
            r"C:\denied_all": {"owner": user_sid, "open_err": 5},
            r"C:\sharing_err": {"owner": user_sid, "open_err": 32},
            r"C:\sec_err": {"owner": user_sid, "get_sec_info_rc": 5},
            r"C:\foreign_rw": {
                "owner": "S-1-5-21-100-200-9999",
                "attrs": private_fs._FILE_ATTRIBUTE_NORMAL,
            },
            r"D:\work": {
                "owner": user_sid,
                "attrs": private_fs._FILE_ATTRIBUTE_DIRECTORY,
                "aces": good_dir_aces,
            },
            "\\\\?\\C:\\": {
                "owner": user_sid,
                "attrs": private_fs._FILE_ATTRIBUTE_DIRECTORY,
                "aces": good_dir_aces,
            },
        }
        api, state = _make_fake_win32_api(user_sid=user_sid, path_specs=specs)
        with _patch_win32_env(api):
            # verify_private_dir: read-only
            self.assertIsNone(private_fs.verify_private_dir(r"C:\priv_dir"))
            with self.assertRaises(FileNotFoundError):
                private_fs.verify_private_dir(r"C:\no_such_dir")
            with self.assertRaises(private_fs.UnsafeTargetError) as ctx_f:
                private_fs.verify_private_dir(r"C:\file.txt")
            self.assertEqual(ctx_f.exception.errno, errno.ENOTDIR)
            with self.assertRaises(private_fs.UnsafeTargetError) as ctx_j:
                private_fs.verify_private_dir(r"C:\junc")
            self.assertEqual(ctx_j.exception.errno, errno.ELOOP)
            with self.assertRaises(private_fs.UnsafeTargetError) as ctx_fat:
                private_fs.verify_private_dir(r"C:\fat_dir")
            self.assertEqual(ctx_fat.exception.errno, private_fs._ENOTSUP)
            with self.assertRaises(private_fs.UnsafeTargetError) as ctx_w:
                private_fs.verify_private_dir(r"C:\wide_dir")
            self.assertEqual(ctx_w.exception.errno, errno.EPERM)
            self.assertEqual(state["set_security_calls"], [])

            # chmod_private on file & dir applies expected SDDL, exact sec_info, and owner=None
            private_fs.chmod_private(r"C:\file.txt")
            private_fs.chmod_private(r"C:\wide_dir")
            self.assertEqual(len(state["set_security_calls"]), 2)
            expected_sec_info = (
                private_fs._DACL_SECURITY_INFORMATION
                | private_fs._PROTECTED_DACL_SECURITY_INFORMATION
            )
            for call, expected_sddl in (
                (state["set_security_calls"][0], private_fs._win32_private_sddl(user_sid, is_dir=False)),
                (state["set_security_calls"][1], private_fs._win32_private_sddl(user_sid, is_dir=True)),
            ):
                self.assertEqual(call["sddl"], expected_sddl)
                self.assertEqual(call["obj_type"], private_fs._SE_FILE_OBJECT)
                self.assertEqual(call["sec_info"], expected_sec_info)
                self.assertIsNone(call["owner"])

            # Bare drive "D:" MUST resolve via abspath("D:") -> "D:\\work" (never "D:\\") on both
            # POSIX mocks and real Windows CI; extended drive root "\\\\?\\C:\\" stays verbatim.
            state["create_file_calls"].clear()
            with mock.patch.object(private_fs.os.path, "sep", "\\"):
                with mock.patch.object(
                    private_fs.os.path, "abspath", return_value=r"D:\work"
                ) as abs_mock:
                    private_fs.chmod_private("D:")
            abs_mock.assert_called_once_with("D:")
            self.assertEqual(state["create_file_calls"][-1]["path"], r"D:\work")

            state["create_file_calls"].clear()
            private_fs.verify_private_dir("\\\\?\\C:\\")
            self.assertEqual(state["create_file_calls"][-1]["path"], "\\\\?\\C:\\")

            # Extended-length path containing ".." / "." and trailing "." / ".." on a regular file
            # (both backslash and forward-slash) MUST fail without modifying ACLs, while a
            # legitimate parent directory via ".." still succeeds.
            state["create_file_calls"].clear()
            before_sec = len(state["set_security_calls"])
            with self.assertRaises(private_fs.UnsafeTargetError) as ctx_ext_dotdot:
                private_fs.chmod_private(r"\\?\C:\work\missing\..\file.txt")
            self.assertEqual(ctx_ext_dotdot.exception.errno, errno.EINVAL)
            self.assertEqual(state["create_file_calls"], [])
            for file_dot_path in (
                r"C:\file.txt\.",
                "C:/file.txt/.",
                r"C:\file.txt\child\..",
                "C:/file.txt/child/..",
            ):
                with mock.patch.object(private_fs.os.path, "sep", "\\"):
                    with mock.patch.object(
                        private_fs.os.path, "abspath", return_value=r"C:\file.txt"
                    ):
                        with self.assertRaises(private_fs.UnsafeTargetError) as ctx_file_dot:
                            private_fs.chmod_private(file_dot_path)
                self.assertEqual(ctx_file_dot.exception.errno, errno.ENOTDIR, msg=file_dot_path)
            self.assertEqual(len(state["set_security_calls"]), before_sec)

            with mock.patch.object(private_fs.os.path, "sep", "\\"):
                with mock.patch.object(
                    private_fs.os.path, "abspath", return_value=r"C:\wide_dir"
                ):
                    private_fs.chmod_private(r"C:\wide_dir\child\..")
            self.assertEqual(len(state["set_security_calls"]), before_sec + 1)

            # Superscript reserved device names rejected BEFORE any Win32 CreateFileW call
            state["create_file_calls"].clear()
            for dev_path in (
                "C:\\dir\\COM\u00b9.txt",
                "C:\\dir\\lpt\u00b3",
                "C:\\dir\\com\u00b2\\child.txt",
            ):
                with self.assertRaises(private_fs.UnsafeTargetError) as ctx_sup:
                    private_fs.chmod_private(dev_path)
                self.assertEqual(ctx_sup.exception.errno, errno.EINVAL)
            self.assertEqual(state["create_file_calls"], [])

            # chmod_private error branches
            with self.assertRaises(private_fs.UnsafeTargetError) as ctx_ads:
                private_fs.chmod_private(r"C:\file.txt:ads")
            self.assertEqual(ctx_ads.exception.errno, errno.EINVAL)
            with self.assertRaises(private_fs.UnsafeTargetError) as ctx_cj:
                private_fs.chmod_private(r"C:\junc")
            self.assertEqual(ctx_cj.exception.errno, errno.ELOOP)
            with self.assertRaises(private_fs.UnsafeTargetError) as ctx_cd:
                private_fs.chmod_private(r"C:\dev")
            self.assertEqual(ctx_cd.exception.errno, errno.EINVAL)
            with self.assertRaises(private_fs.UnsafeTargetError) as ctx_cts:
                private_fs.chmod_private(r"C:\file.txt\\")
            self.assertEqual(ctx_cts.exception.errno, errno.ENOTDIR)
            with self.assertRaises(OSError) as ctx_cfat:
                private_fs.chmod_private(r"C:\fat_dir")
            self.assertEqual(ctx_cfat.exception.errno, private_fs._ENOTSUP)
            with self.assertRaises(private_fs.UnsafeTargetError) as ctx_fro:
                private_fs.chmod_private(r"C:\foreign_ro")
            self.assertEqual(ctx_fro.exception.errno, errno.EPERM)
            with self.assertRaises(private_fs.UnsafeTargetError) as ctx_frw:
                private_fs.chmod_private(r"C:\foreign_rw")
            self.assertEqual(ctx_frw.exception.errno, errno.EPERM)
            with self.assertRaises(PermissionError):
                private_fs.chmod_private(r"C:\locked_own")
            with self.assertRaises(PermissionError):
                private_fs.chmod_private(r"C:\denied_all")
            with self.assertRaises(PermissionError) as ctx_sh:
                private_fs.chmod_private(r"C:\sharing_err")
            self.assertEqual(getattr(ctx_sh.exception, "winerror", None), 32)
            with self.assertRaises(PermissionError):
                private_fs.chmod_private(r"C:\sec_err")

        self.assertEqual(state["open_handles"], {})
        self.assertEqual(state["live_allocs"], {})

        # ConvertStringSD / GetSecurityDescriptorDacl / SetSecurityInfo failures
        for bad_kwargs, expected_cls in (
            ({"convert_sddl_err": 87}, OSError),
            ({"convert_sddl_returns_null": True}, OSError),
            ({"get_sd_dacl_fail": True}, OSError),
            ({"set_security_info_rc": 5}, PermissionError),
        ):
            bad_api, bad_state = _make_fake_win32_api(
                user_sid=user_sid, path_specs=specs, **bad_kwargs  # type: ignore[arg-type]
            )
            with _patch_win32_env(bad_api):
                with self.assertRaises(expected_cls):
                    private_fs.chmod_private(r"C:\file.txt")
            self.assertEqual(bad_state["open_handles"], {})
            self.assertEqual(bad_state["live_allocs"], {})

    def test_windows_mkdir_private_create_fd_two_phase_and_atomic_write(self) -> None:
        user_sid = "S-1-5-21-100-200-1001"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # 1. Non-ACL volume rejected BEFORE creating directory or file
            fat_api, fat_state = _make_fake_win32_api(
                user_sid=user_sid, default_persistent_acls=False
            )
            with _patch_win32_env(fat_api):
                with self.assertRaises(OSError) as ctx_md:
                    private_fs.mkdir_private(root / "no_acl_dir")
                self.assertEqual(ctx_md.exception.errno, private_fs._ENOTSUP)
                self.assertEqual(fat_state["create_dir_calls"], [])

                with self.assertRaises(OSError) as ctx_fd:
                    private_fs.create_private_exclusive_fd(root / "no_acl_file.bin")
                self.assertEqual(ctx_fd.exception.errno, private_fs._ENOTSUP)
                self.assertEqual(
                    [c for c in fat_state["create_file_calls"] if c["disposition"] == private_fs._CREATE_NEW],
                    [],
                )
            self.assertEqual(fat_state["open_handles"], {})
            self.assertEqual(fat_state["live_allocs"], {})

            # 2. mkdir_private creates nested dirs with creation-time SDDL, and exist_ok=True only verifies
            api, state = _make_fake_win32_api(user_sid=user_sid)
            with _patch_win32_env(api):
                target_dir = root / "p1" / "p2"
                private_fs.mkdir_private(target_dir, parents=True, exist_ok=True)
                self.assertEqual(len(state["create_dir_calls"]), 2)
                for call in state["create_dir_calls"]:
                    self.assertEqual(call["bInheritHandle"], 0)
                    self.assertEqual(
                        call["sddl"], private_fs._win32_private_sddl(user_sid, is_dir=True)
                    )

                # exist_ok=True on existing dir NEVER calls SetSecurityInfo or CreateDirectoryW
                private_fs.mkdir_private(target_dir, exist_ok=True)
                self.assertEqual(len(state["create_dir_calls"]), 2)
                self.assertEqual(state["set_security_calls"], [])

                with self.assertRaises(FileExistsError):
                    private_fs.mkdir_private(target_dir, exist_ok=False)
                with self.assertRaises(FileNotFoundError):
                    private_fs.mkdir_private(root / "no_parent" / "c", parents=False)

                # 3. create_private_exclusive_fd passes dwShareMode=0, CREATE_NEW, SDDL, O_NOINHERIT
                excl = target_dir / "excl.bin"
                fd = private_fs.create_private_exclusive_fd(excl)
                try:
                    os.write(fd, b"win-secret")
                    self.assertFalse(os.get_inheritable(fd))
                finally:
                    os.close(fd)
                self.assertEqual(excl.read_bytes(), b"win-secret")
                new_calls = [
                    c for c in state["create_file_calls"] if c["disposition"] == private_fs._CREATE_NEW
                ]
                self.assertEqual(len(new_calls), 1)
                self.assertEqual(new_calls[0]["share"], 0)
                self.assertEqual(new_calls[0]["sa"]["bInheritHandle"], 0)
                self.assertEqual(
                    new_calls[0]["sa"]["sddl"],
                    private_fs._win32_private_sddl(user_sid, is_dir=False),
                )
                self.assertEqual(
                    state["open_osfhandle_calls"][0][1],
                    os.O_WRONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOINHERIT", 0),
                )

                # Existing file -> FileExistsError; missing parent -> FileNotFoundError; trailing / -> EISDIR
                with self.assertRaises(FileExistsError):
                    private_fs.create_private_exclusive_fd(excl)
                with self.assertRaises(FileNotFoundError):
                    private_fs.create_private_exclusive_fd(root / "missing_p" / "x.bin")
                with self.assertRaises(private_fs.UnsafeTargetError) as ctx_ts:
                    private_fs.create_private_exclusive_fd(str(target_dir) + "/")
                self.assertEqual(ctx_ts.exception.errno, errno.EISDIR)

                # 4. atomic_write_private_bytes & text on mocked Windows
                out_file = target_dir / "state.json"
                private_fs.atomic_write_private_text(out_file, '{"ok": true}\n')
                self.assertEqual(out_file.read_text(encoding="utf-8"), '{"ok": true}\n')
                self.assertEqual(state["set_security_calls"], [])

                # Rejects WSL LX symlink (0xA000001D) and ADS before creating temp files
                fake_lx = SimpleNamespace(
                    st_mode=stat.S_IFREG | 0o600,
                    st_file_attributes=0x420,
                    st_reparse_tag=0xA000001D,
                )
                with mock.patch.object(private_fs.os, "lstat", return_value=fake_lx):
                    with self.assertRaises(private_fs.UnsafeTargetError) as ctx_lx:
                        private_fs.atomic_write_private_bytes(out_file, b"nope")
                self.assertEqual(ctx_lx.exception.errno, errno.ELOOP)
                with self.assertRaises(private_fs.UnsafeTargetError) as ctx_ads:
                    private_fs.atomic_write_private_bytes(str(out_file) + ":stream", b"nope")
                self.assertEqual(ctx_ads.exception.errno, errno.EINVAL)

                # Rejects trailing slash, raw final "." / "..", bare drive "C:", and \\?\ with "."/".."
                # BEFORE abspath normalization — zero temp files, zero Win32/replace calls, target intact!
                before_cf = len(state["create_file_calls"])
                replace_spy = mock.Mock(side_effect=AssertionError("os.replace must not run"))
                with mock.patch.object(atomic_io.os, "replace", replace_spy):
                    for bad_file_target, expected_errno in (
                        (str(target_dir) + "\\", errno.EISDIR),
                        (str(out_file) + "\\.", errno.EISDIR),
                        (str(out_file) + "/.", errno.EISDIR),
                        (str(out_file) + "\\..", errno.EISDIR),
                        ("C:", errno.EISDIR),
                        ("C:.", errno.EISDIR),
                        ("C:..", errno.EISDIR),
                        (r"\\?\C:\work\missing\..\state.json", errno.EINVAL),
                        (r"\\?\C:\work\.\state.json", errno.EINVAL),
                    ):
                        with self.assertRaises(private_fs.UnsafeTargetError) as ctx_bad_t:
                            private_fs.atomic_write_private_bytes(bad_file_target, b"overwrite")
                        self.assertEqual(ctx_bad_t.exception.errno, expected_errno, msg=bad_file_target)
                    for bad_fd_target in (
                        str(out_file) + "\\.",
                        "C:",
                        "C:.",
                        "C:..",
                        str(target_dir / "COM\u00b9.txt"),
                    ):
                        with self.assertRaises(private_fs.UnsafeTargetError):
                            private_fs.create_private_exclusive_fd(bad_fd_target)
                replace_spy.assert_not_called()
                self.assertEqual(len(state["create_file_calls"]), before_cf)
                self.assertEqual(out_file.read_text(encoding="utf-8"), '{"ok": true}\n')
                self.assertEqual([p.name for p in target_dir.glob(".pyzk.*")], [])

            self.assertEqual(state["open_handles"], {})
            self.assertEqual(state["live_allocs"], {})

            # 4b. Post-create HANDLE FILE_PERSISTENT_ACLS check catches volume mismatch after CREATE_NEW
            mismatch_path = root / "vol_mismatch.bin"
            mm_api, mm_state = _make_fake_win32_api(
                user_sid=user_sid,
                default_persistent_acls=True,
                new_file_persistent_acls=False,
            )
            with _patch_win32_env(mm_api):
                with self.assertRaises(OSError) as ctx_mm:
                    private_fs.create_private_exclusive_fd(mismatch_path)
            self.assertEqual(ctx_mm.exception.errno, private_fs._ENOTSUP)
            self.assertFalse(mismatch_path.exists())
            self.assertEqual(mm_state["open_osfhandle_calls"], [])
            self.assertEqual(len(mm_state["created_handles"]), 1)
            self.assertEqual(mm_state["closed_handles"].count(mm_state["created_handles"][0]), 1)
            self.assertEqual(mm_state["open_handles"], {})
            self.assertEqual(mm_state["live_allocs"], {})

            # 4c. Relative path is anchored once before precheck/create/replace even if CWD changes
            dir_a = root / "cwd_a"
            dir_b = root / "cwd_b"
            dir_a.mkdir()
            dir_b.mkdir()
            anchor_api, anchor_state = _make_fake_win32_api(user_sid=user_sid)
            old_cwd = os.getcwd()
            os.chdir(dir_a)
            try:
                orig_create_file = anchor_api.create_file

                def chdir_on_parent_check(*args: Any) -> Any:
                    res = orig_create_file(*args)
                    if args[4] == private_fs._OPEN_EXISTING:
                        os.chdir(dir_b)
                    return res

                anchored_api = private_fs._Win32SecurityApi(
                    **{**anchor_api.__dict__, "create_file": chdir_on_parent_check}
                )
                with _patch_win32_env(anchored_api):
                    private_fs.atomic_write_private_bytes("anchored.bin", b"stay-in-a")
            finally:
                os.chdir(old_cwd)
            self.assertEqual((dir_a / "anchored.bin").read_bytes(), b"stay-in-a")
            self.assertFalse((dir_b / "anchored.bin").exists())
            self.assertEqual(anchor_state["open_handles"], {})
            self.assertEqual(anchor_state["live_allocs"], {})

            # 5. mkdir_private Windows concurrent ERROR_ALREADY_EXISTS races & cross-volume intermediate check
            def racing_create_dir(path_str: str, _sa: Any) -> int:
                os.mkdir(path_str, 0o700)
                race_state["last_error"] = private_fs._ERROR_ALREADY_EXISTS
                return 0

            race_api, race_state = _make_fake_win32_api(
                user_sid=user_sid, create_dir_side_effect=racing_create_dir
            )
            with _patch_win32_env(race_api):
                private_fs.mkdir_private(root / "r1" / "r2", parents=True, exist_ok=True)
                with self.assertRaises(FileExistsError):
                    private_fs.mkdir_private(root / "r3", exist_ok=False)
            self.assertEqual(race_state["open_handles"], {})
            self.assertEqual(race_state["live_allocs"], {})

            # Intermediate ERROR_ALREADY_EXISTS pointing to a non-ACL volume fails with ENOTSUP
            xvol_mid = root / "xvol_mid"
            xvol_child = xvol_mid / "child"

            def xvol_racing_create_dir(path_str: str, _sa: Any) -> int:
                os.mkdir(path_str, 0o700)
                xvol_state["last_error"] = private_fs._ERROR_ALREADY_EXISTS
                return 0

            xvol_api, xvol_state = _make_fake_win32_api(
                user_sid=user_sid,
                path_specs={
                    str(xvol_mid): {
                        "attrs": private_fs._FILE_ATTRIBUTE_DIRECTORY,
                        "persistent_acls": False,
                    }
                },
                create_dir_side_effect=xvol_racing_create_dir,
            )
            with _patch_win32_env(xvol_api):
                with self.assertRaises(OSError) as ctx_xvol:
                    private_fs.mkdir_private(xvol_child, parents=True, exist_ok=True)
            self.assertEqual(ctx_xvol.exception.errno, private_fs._ENOTSUP)
            self.assertFalse(xvol_child.exists())
            self.assertEqual(len(xvol_state["create_dir_calls"]), 1)
            self.assertEqual(xvol_state["open_handles"], {})
            self.assertEqual(xvol_state["live_allocs"], {})

            def failing_create_dir(_path: str, _sa: Any) -> int:
                fail_state["last_error"] = 5
                return 0

            fail_api, fail_state = _make_fake_win32_api(
                user_sid=user_sid, create_dir_side_effect=failing_create_dir
            )
            with _patch_win32_env(fail_api):
                with self.assertRaises(PermissionError):
                    private_fs.mkdir_private(root / "denied_dir")
            self.assertEqual(fail_state["open_handles"], {})
            self.assertEqual(fail_state["live_allocs"], {})

            # 6. Two-phase HANDLE/fd cleanup in create_private_exclusive_fd
            # Phase 1: open_osfhandle fails -> CloseHandle closes exact created handle ONCE
            # BEFORE os.unlink, and os.close is NOT called.
            p1_path = root / "phase1_fail.bin"

            def fail_osfhandle(_hval: int, _flags: int) -> int:
                raise OSError(errno.EMFILE, "too many open CRT fds")

            p1_api, p1_state = _make_fake_win32_api(
                user_sid=user_sid, open_osfhandle_side_effect=fail_osfhandle
            )
            real_unlink = os.unlink

            def recording_unlink(p: str) -> None:
                p1_state["events"].append(("unlink", p))
                real_unlink(p)

            close_spy = mock.Mock(side_effect=AssertionError("os.close must not run in Phase 1"))
            with _patch_win32_env(p1_api):
                with mock.patch.object(private_fs.os, "unlink", side_effect=recording_unlink):
                    with mock.patch.object(private_fs.os, "close", close_spy):
                        with self.assertRaises(OSError) as ctx_p1:
                            private_fs.create_private_exclusive_fd(p1_path)
            self.assertEqual(ctx_p1.exception.errno, errno.EMFILE)
            close_spy.assert_not_called()
            self.assertFalse(p1_path.exists())
            self.assertEqual(len(p1_state["created_handles"]), 1)
            created_h = p1_state["created_handles"][0]
            self.assertEqual(p1_state["closed_handles"].count(created_h), 1)
            # Verify CloseHandle(created_h) ran strictly BEFORE os.unlink
            self.assertLess(
                p1_state["events"].index(("CloseHandle", created_h)),
                p1_state["events"].index(("unlink", str(p1_path))),
            )
            self.assertEqual(p1_state["open_handles"], {})
            self.assertEqual(p1_state["live_allocs"], {})

            # Phase 2: os.set_inheritable fails after open_osfhandle -> os.close BEFORE os.unlink,
            # and CloseHandle MUST NOT be called on the transferred handle!
            p2_path = root / "phase2_fail.bin"
            p2_api, p2_state = _make_fake_win32_api(user_sid=user_sid)
            real_close = os.close
            p2_events: list[str] = []

            def tracking_close(fd_val: int) -> None:
                p2_events.append("os.close")
                real_close(fd_val)

            def tracking_unlink_p2(p: str) -> None:
                p2_events.append("os.unlink")
                real_unlink(p)

            with _patch_win32_env(p2_api):
                with mock.patch.object(
                    private_fs.os,
                    "set_inheritable",
                    side_effect=OSError(errno.EINVAL, "set_inheritable failed"),
                ):
                    with mock.patch.object(private_fs.os, "close", side_effect=tracking_close):
                        with mock.patch.object(
                            private_fs.os, "unlink", side_effect=tracking_unlink_p2
                        ):
                            with self.assertRaises(OSError) as ctx_p2:
                                private_fs.create_private_exclusive_fd(p2_path)
            self.assertEqual(ctx_p2.exception.errno, errno.EINVAL)
            self.assertEqual(p2_events, ["os.close", "os.unlink"])
            self.assertFalse(p2_path.exists())
            # The transferred handle must NOT appear in CloseHandle calls
            transferred_handle = p2_state["open_osfhandle_calls"][0][0]
            self.assertNotIn(transferred_handle, p2_state["closed_handles"])
            self.assertEqual(p2_state["open_handles"], {})
            self.assertEqual(p2_state["live_allocs"], {})


@unittest.skipUnless(os.name == "nt", "Native Windows NTFS private_fs tests")
class TestPrivateFsWindowsNative(unittest.TestCase):
    def _read_ntfs_owner_sid(self, path: Path) -> str:
        api = private_fs._load_win32_security_api()
        handle = private_fs._win32_open_handle(
            api,
            os.path.abspath(str(path)),
            private_fs._READ_CONTROL | private_fs._FILE_READ_ATTRIBUTES,
            follow_symlinks=False,
        )
        try:
            owner_psid = api.c_void_p()
            sd_ptr = api.c_void_p()
            rc = api.get_security_info(
                handle,
                private_fs._SE_FILE_OBJECT,
                private_fs._OWNER_SECURITY_INFORMATION,
                api.byref(owner_psid),
                None,
                None,
                None,
                api.byref(sd_ptr),
            )
            self.assertEqual(rc, 0, msg=f"GetSecurityInfo failed for {path}: {rc}")
            try:
                owner_sid = private_fs._win32_sid_to_str(api, owner_psid.value)
            finally:
                if sd_ptr.value:
                    api.local_free(sd_ptr)
            self.assertIsNotNone(owner_sid, msg=f"Owner SID was NULL for {path}")
            assert owner_sid is not None
            return owner_sid
        finally:
            api.close_handle(handle)

    def test_native_ntfs_mkdir_verify_chmod_exclusive_atomic_and_junction(self) -> None:
        api = private_fs._load_win32_security_api()
        expected_user_sid = private_fs._win32_current_user_sid(api)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            priv_dir = root / "priv_dir"
            private_fs.mkdir_private(priv_dir)
            private_fs.verify_private_dir(priv_dir)
            self.assertTrue(private_fs.is_owned_by_current_user(priv_dir))
            self.assertTrue(private_fs.is_private_path(priv_dir))
            self.assertEqual(self._read_ntfs_owner_sid(priv_dir), expected_user_sid)

            # Wide parent directory (Authenticated Users Read) -> created file is still born private
            wide_parent = root / "wide_parent"
            wide_parent.mkdir()
            grant = subprocess.run(
                ["icacls", str(wide_parent), "/grant", "*S-1-5-11:(OI)(CI)R"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(grant.returncode, 0, msg=grant.stdout + grant.stderr)
            self.assertFalse(private_fs.is_private_path(wide_parent))
            with self.assertRaises(private_fs.UnsafeTargetError):
                private_fs.mkdir_private(wide_parent, exist_ok=True)
            # Parent ACL must NOT have been modified by mkdir_private(exist_ok=True)
            self.assertFalse(private_fs.is_private_path(wide_parent))

            # create_private_exclusive_fd inside wide parent is born private & blocks concurrent reads
            excl = wide_parent / "born_private.bin"
            fd = private_fs.create_private_exclusive_fd(excl)
            try:
                self.assertFalse(os.get_inheritable(fd))
                os.write(fd, b"ntfs-secret")
                with self.assertRaises(PermissionError):
                    open(excl, "rb").close()
                with self.assertRaises(FileExistsError):
                    private_fs.create_private_exclusive_fd(excl)
            finally:
                os.close(fd)
            self.assertTrue(private_fs.is_private_path(excl))
            self.assertEqual(self._read_ntfs_owner_sid(excl), expected_user_sid)
            self.assertFalse(private_fs.is_private_path(wide_parent))

            # atomic_write_private_text inside wide parent keeps target private & parent untouched
            tok = wide_parent / "oauth.json"
            private_fs.atomic_write_private_text(tok, '{"token": "ok"}\n')
            self.assertEqual(tok.read_bytes(), b'{"token": "ok"}\n')
            self.assertTrue(private_fs.is_private_path(tok))
            self.assertEqual(self._read_ntfs_owner_sid(tok), expected_user_sid)
            self.assertFalse(private_fs.is_private_path(wide_parent))

            # Both non-elevated (TokenUser owner) and elevated (privileged TokenOwner)
            # tokens own directories created via stdlib mkdir() and can harden them.
            self.assertTrue(private_fs.is_owned_by_current_user(wide_parent))
            private_fs.chmod_private(wide_parent)
            private_fs.verify_private_dir(wide_parent)
            self.assertTrue(private_fs.is_private_path(wide_parent))

            # chmod_private hardens a TokenUser-owned directory whose DACL was widened
            owned_wide_dir = root / "owned_wide_dir"
            private_fs.mkdir_private(owned_wide_dir)
            widen = subprocess.run(
                ["icacls", str(owned_wide_dir), "/grant", "*S-1-5-11:(OI)(CI)R"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(widen.returncode, 0, msg=widen.stdout + widen.stderr)
            self.assertTrue(private_fs.is_owned_by_current_user(owned_wide_dir))
            self.assertFalse(private_fs.is_private_path(owned_wide_dir))
            private_fs.chmod_private(owned_wide_dir)
            private_fs.verify_private_dir(owned_wide_dir)
            self.assertTrue(private_fs.is_private_path(owned_wide_dir))

            # NTFS directory junction rejected everywhere
            real_target = root / "real_dir"
            private_fs.mkdir_private(real_target)
            junc = root / "dir_junction"
            mk = subprocess.run(
                ["cmd", "/c", "mklink", "/J", str(junc), str(real_target)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(mk.returncode, 0, msg=mk.stdout + mk.stderr)
            self.assertTrue(private_fs.is_reparse_link(os.lstat(junc)))
            self.assertFalse(private_fs.is_owned_by_current_user(junc))
            self.assertFalse(private_fs.is_private_path(junc))
            with self.assertRaises(private_fs.UnsafeTargetError) as ctx_v:
                private_fs.verify_private_dir(junc)
            self.assertEqual(ctx_v.exception.errno, errno.ELOOP)
            with self.assertRaises(private_fs.UnsafeTargetError) as ctx_c:
                private_fs.chmod_private(junc)
            self.assertEqual(ctx_c.exception.errno, errno.ELOOP)
            with self.assertRaises(private_fs.UnsafeTargetError) as ctx_w:
                private_fs.atomic_write_private_bytes(junc, b"x")
            self.assertEqual(ctx_w.exception.errno, errno.ELOOP)


if __name__ == "__main__":
    unittest.main()
