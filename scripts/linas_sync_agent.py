#!/usr/bin/env python3
"""LINAS 双向文件同步代理（仅依赖 Python 标准库）。

用法：
  python3 linas_sync_agent.py --server https://nas.example --token <设备令牌> --folder /path/to/local
可选：
  --delete        根据上次同步状态同步删除（远端删除移入同步目录 .linas-trash/<device>，本地删除移入 .linas-trash-local）
  --watch 30      每 30 秒同步一次并持续运行
  --state FILE    自定义状态文件路径（默认位于同步目录 .linas-sync-state.json）
"""
import argparse
import hashlib
import http.client
import json
import os
import shutil
import sys
import time
import urllib.parse
import uuid

EXCLUDED_NAMES = {".linas-trash", ".linas-trash-local", ".linas-sync-state.json"}
MAX_FILE_SIZE = 2 * 1024 * 1024 * 1024


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def scan_local(root):
    items = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in EXCLUDED_NAMES and not d.startswith(".linas-upload-")]
        for name in filenames:
            if name in EXCLUDED_NAMES or name.startswith(".linas-upload-"):
                continue
            full = os.path.join(dirpath, name)
            try:
                if os.path.islink(full) or not os.path.isfile(full):
                    continue
                st = os.stat(full)
                if st.st_size > MAX_FILE_SIZE:
                    continue
                rel = os.path.relpath(full, root).replace(os.sep, "/")
                items[rel] = {"size": st.st_size, "mtime_ms": int(st.st_mtime * 1000), "sha256": sha256_file(full)}
            except OSError as exc:
                print(f"[warn] 无法读取 {full}: {exc}", file=sys.stderr)
    return items


def parse_server(server):
    parsed = urllib.parse.urlsplit(server.rstrip("/"))
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("--server 必须是 http:// 或 https:// 地址")
    return parsed


def request_json(server, method, path, token, payload=None):
    parsed = parse_server(server)
    conn_cls = http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
    conn = conn_cls(parsed.hostname, parsed.port, timeout=60)
    headers = {"X-Linas-Device-Token": token, "Accept": "application/json"}
    body = None
    if payload is not None:
        body = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    try:
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        if resp.status < 200 or resp.status >= 300:
            raise RuntimeError(f"服务端返回 {resp.status}: {raw[:300].decode('utf-8', 'replace')}")
        return json.loads(raw.decode("utf-8")) if raw else {}
    finally:
        conn.close()


def download_file(server, rel, dest, token, expected_sha, mtime_ms):
    parsed = parse_server(server)
    conn_cls = http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
    conn = conn_cls(parsed.hostname, parsed.port, timeout=300)
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    tmp = dest + ".linas-download-" + uuid.uuid4().hex[:8]
    try:
        conn.request("GET", "/api/v1/client-sync/device/file?" + urllib.parse.urlencode({"path": rel}), headers={"X-Linas-Device-Token": token})
        resp = conn.getresponse()
        if resp.status == 404:
            resp.read()
            return False
        if resp.status != 200:
            raise RuntimeError(f"下载 {rel} 失败: HTTP {resp.status}")
        h = hashlib.sha256()
        with open(tmp, "wb") as f:
            while True:
                chunk = resp.read(1024 * 1024)
                if not chunk:
                    break
                f.write(chunk)
                h.update(chunk)
        got = h.hexdigest()
        if expected_sha and got != expected_sha:
            raise RuntimeError(f"下载 {rel} 校验和不匹配")
        os.replace(tmp, dest)
        if mtime_ms:
            ts = mtime_ms / 1000.0
            os.utime(dest, (ts, ts))
        return True
    finally:
        conn.close()
        if os.path.exists(tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass


def upload_file(server, rel, src, token, expected_sha):
    parsed = parse_server(server)
    conn_cls = http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
    conn = conn_cls(parsed.hostname, parsed.port, timeout=300)
    size = os.path.getsize(src)
    headers = {"X-Linas-Device-Token": token, "Content-Type": "application/octet-stream", "Content-Length": str(size)}
    if expected_sha:
        headers["X-Linas-Sha256"] = expected_sha
    try:
        conn.putrequest("PUT", "/api/v1/client-sync/device/file?" + urllib.parse.urlencode({"path": rel}))
        for k, v in headers.items():
            conn.putheader(k, v)
        conn.endheaders()
        with open(src, "rb") as f:
            while True:
                chunk = f.read(1024 * 1024)
                if not chunk:
                    break
                conn.send(chunk)
        resp = conn.getresponse()
        raw = resp.read()
        if resp.status < 200 or resp.status >= 300:
            raise RuntimeError(f"上传 {rel} 失败: HTTP {resp.status} {raw[:300].decode('utf-8', 'replace')}")
        data = json.loads(raw.decode("utf-8"))
        if expected_sha and data.get("sha256") != expected_sha:
            raise RuntimeError(f"上传 {rel} 服务端校验和不匹配")
        return data
    finally:
        conn.close()


def delete_remote(server, rel, token):
    parsed = parse_server(server)
    conn_cls = http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
    conn = conn_cls(parsed.hostname, parsed.port, timeout=60)
    try:
        conn.request("DELETE", "/api/v1/client-sync/device/file?" + urllib.parse.urlencode({"path": rel}), headers={"X-Linas-Device-Token": token})
        resp = conn.getresponse()
        raw = resp.read()
        if resp.status < 200 or resp.status >= 300:
            raise RuntimeError(f"删除远端 {rel} 失败: HTTP {resp.status} {raw[:200].decode('utf-8', 'replace')}")
    finally:
        conn.close()


def load_state(path):
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data.get("files", {}) if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_state(path, files):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({"version": 1, "files": files}, f, ensure_ascii=False, sort_keys=True)
    os.replace(tmp, path)


def move_local_to_trash(root, rel):
    src = os.path.join(root, rel)
    trash = os.path.join(root, ".linas-trash-local", time.strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:6])
    os.makedirs(trash, exist_ok=True)
    dest = os.path.join(trash, rel.replace("/", "__"))
    shutil.move(src, dest)
    parent = os.path.dirname(src)
    while parent != root and parent.startswith(root):
        try:
            os.rmdir(parent)
        except OSError:
            break
        parent = os.path.dirname(parent)


def sync_once(server, token, root, state_path, allow_delete, dry_run=False):
    manifest = request_json(server, "GET", "/api/v1/client-sync/device/manifest", token)
    server_items = {item["path"]: item for item in manifest.get("items", []) if item.get("path") and item.get("sha256")}
    local_items = scan_local(root)
    state = load_state(state_path)
    new_state = dict(state)
    uploaded = downloaded = deleted = conflicts = 0
    errors = []

    def do_upload(rel):
        nonlocal uploaded
        if dry_run:
            print(f"[dry-run] 上传 {rel}")
            return True
        try:
            upload_file(server, rel, os.path.join(root, rel), token, local_items[rel]["sha256"])
            new_state[rel] = local_items[rel]["sha256"]
            uploaded += 1
            print(f"[upload] {rel}")
            return True
        except Exception as exc:
            errors.append(f"{rel}: {exc}")
            print(f"[error] {exc}", file=sys.stderr)
            return False

    def do_download(rel, sitem):
        nonlocal downloaded
        if dry_run:
            print(f"[dry-run] 下载 {rel}")
            return True
        try:
            ok = download_file(server, rel, os.path.join(root, rel), token, sitem.get("sha256"), sitem.get("mtime_ms", 0))
            if ok:
                new_state[rel] = sitem["sha256"]
                downloaded += 1
                print(f"[download] {rel}")
            return ok
        except Exception as exc:
            errors.append(f"{rel}: {exc}")
            print(f"[error] {exc}", file=sys.stderr)
            return False

    for rel in sorted(set(server_items) | set(local_items)):
        sitem = server_items.get(rel)
        litem = local_items.get(rel)
        if sitem and not litem:
            tracked = state.get(rel) == sitem["sha256"]
            if allow_delete and tracked and rel not in local_items:
                if not dry_run:
                    try:
                        delete_remote(server, rel, token)
                        new_state.pop(rel, None)
                        deleted += 1
                        print(f"[delete-remote] {rel}")
                    except Exception as exc:
                        errors.append(f"{rel}: {exc}")
                        print(f"[error] {exc}", file=sys.stderr)
                continue
            do_download(rel, sitem)
        elif litem and not sitem:
            tracked = state.get(rel) == litem["sha256"]
            if allow_delete and tracked:
                if dry_run:
                    print(f"[dry-run] 本地删除 {rel}")
                else:
                    try:
                        move_local_to_trash(root, rel)
                        new_state.pop(rel, None)
                        deleted += 1
                        print(f"[delete-local] {rel}")
                    except Exception as exc:
                        errors.append(f"{rel}: {exc}")
                        print(f"[error] {exc}", file=sys.stderr)
                continue
            do_upload(rel)
        elif sitem and litem:
            if sitem["sha256"] == litem["sha256"]:
                new_state[rel] = litem["sha256"]
                continue
            server_base = sitem["sha256"] == state.get(rel)
            local_base = litem["sha256"] == state.get(rel)
            if local_base and not server_base:
                do_download(rel, sitem)
            elif server_base and not local_base:
                do_upload(rel)
            elif litem["mtime_ms"] > sitem.get("mtime_ms", 0):
                do_upload(rel)
            else:
                do_download(rel, sitem)
            conflicts += 1
    if not dry_run:
        save_state(state_path, new_state)
    print(f"同步完成：上传 {uploaded}，下载 {downloaded}，删除 {deleted}，冲突/更新 {conflicts}，错误 {len(errors)}")
    return len(errors) == 0


def main():
    parser = argparse.ArgumentParser(description="LINAS 客户端双向同步代理")
    parser.add_argument("--server", required=True)
    parser.add_argument("--token", required=True)
    parser.add_argument("--folder", required=True)
    parser.add_argument("--state", default="")
    parser.add_argument("--delete", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--watch", type=int, default=0)
    args = parser.parse_args()
    root = os.path.abspath(args.folder)
    if not os.path.isdir(root):
        print(f"同步目录不存在: {root}", file=sys.stderr)
        sys.exit(2)
    state_path = args.state or os.path.join(root, ".linas-sync-state.json")
    if args.watch > 0:
        while True:
            try:
                sync_once(args.server, args.token, root, state_path, args.delete, args.dry_run)
            except Exception as exc:
                print(f"[error] {exc}", file=sys.stderr)
            time.sleep(args.watch)
    else:
        try:
            ok = sync_once(args.server, args.token, root, state_path, args.delete, args.dry_run)
        except Exception as exc:
            print(f"[error] {exc}", file=sys.stderr)
            sys.exit(1)
        sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()