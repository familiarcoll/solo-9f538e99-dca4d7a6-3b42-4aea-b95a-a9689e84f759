"""子网领用端到端测试：真实 uvicorn 子进程 + 真实 UDP 探测/回包。"""
from __future__ import annotations

import concurrent.futures
import ipaddress
import os
import subprocess
import sys
import time

import httpx
import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PORT = 18112
BASE = f"http://127.0.0.1:{PORT}"


@pytest.fixture(scope="session")
def server():
    env = dict(os.environ)
    env.update({
        "ECHO_BIND_HOST": "127.0.0.1",
        "ECHO_A_PORT": "19201",
        "ECHO_B_PORT": "19202",
    })
    proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "app.main:app",
         "--host", "127.0.0.1", "--port", str(PORT)],
        cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True)
    try:
        deadline = time.time() + 20
        while time.time() < deadline:
            try:
                if httpx.get(f"{BASE}/routes", timeout=2).status_code == 200:
                    break
            except httpx.TransportError:
                time.sleep(0.2)
        else:
            out = proc.stdout.read() if proc.stdout else ""
            raise RuntimeError(f"server did not start:\n{out}")
        yield BASE
    finally:
        proc.terminate()
        proc.wait(10)


@pytest.fixture()
def client(server):
    with httpx.Client(base_url=server, timeout=10) as c:
        assert c.post("/admin/reset").status_code == 200
        yield c


def committed_map(client) -> dict:
    return {r["prefix"]: r["endpoint"] for r in client.get("/routes").json()["committed"]}


def lease(client, pool="10.1.0.0/16", prefixlen=24, endpoint="echo-b",
          strategy="best_fit", expect=201):
    r = client.post("/leases", json={
        "pool": pool, "prefixlen": prefixlen,
        "endpoint": endpoint, "strategy": strategy})
    assert r.status_code == expect, r.text
    return r


def test_lease_basic_and_route_coexists(client):
    r = lease(client)
    body = r.json()
    ls = body["lease"]
    assert ls["subnet"] == "10.1.0.0/24" and ls["pool"] == "10.1.0.0/16"
    assert ls["endpoint"] == "echo-b" and ls["status"] == "active"
    assert ls["lease_id"].startswith("LS-")
    assert "best_fit" in body["rule"]  # 接口显式写明划拨规则
    # 领用记录与正式路由同时生效
    committed = committed_map(client)
    assert committed["10.1.0.0/24"] == "echo-b"
    assert committed["10.1.0.0/16"] == "echo-a"  # 地址池本身保留
    assert client.get("/leases").json()["leases"][0]["lease_id"] == ls["lease_id"]


def test_lease_must_be_more_specific_and_pool_must_exist(client):
    # 不比池更具体
    r = lease(client, pool="10.1.0.0/16", prefixlen=16, expect=400)
    assert "更具体" in r.json()["detail"]
    r = lease(client, pool="10.1.0.0/16", prefixlen=8, expect=400)
    # 地址池不是正式路由
    r = lease(client, pool="172.16.0.0/12", prefixlen=24, expect=404)
    # 非法输入
    r = lease(client, pool="not-a-cidr", prefixlen=24, expect=400)
    r = lease(client, pool="10.1.0.0/16", prefixlen=33, expect=422)
    # 失败后原有记录/路由不变
    assert "/leases" not in client.get("/routes").json()["committed"][0]["prefix"]
    assert client.get("/leases").json()["leases"] == []


def test_lease_avoids_existing_more_specific_routes_even_same_endpoint(client):
    # 预置更具体路由，下一跳与申请相同也必须避开
    r = client.post("/routes", json={"prefix": "10.1.0.0/24", "endpoint": "echo-b"})
    assert r.status_code == 200
    ls = lease(client, prefixlen=24, endpoint="echo-b").json()["lease"]
    # /24 粒度下 10.1.0.0/24 整块被占，下一个对齐 /24 是 10.1.1.0/24
    assert ls["subnet"] == "10.1.1.0/24"
    assert ipaddress.ip_network(ls["subnet"]).subnet_of(
        ipaddress.ip_network("10.1.0.0/16"))
    # 更细粒度申请 /25：10.1.0.0/24 与 10.1.1.0/24 均已占用，最低候选在 10.1.2.0/24
    fine = lease(client, prefixlen=25, endpoint="echo-b").json()["lease"]
    assert fine["subnet"] == "10.1.2.0/25"


def test_lease_strategies_on_fragmented_pool(client):
    # 碎片布局：高位 /17 被切走，best_fit 连续从低位最小可容纳块划拨
    client.post("/routes", json={"prefix": "10.1.128.0/17", "endpoint": "echo-a"})
    low = lease(client, prefixlen=24, strategy="best_fit").json()["lease"]
    assert low["subnet"] == "10.1.0.0/24"
    nxt = lease(client, prefixlen=24, strategy="best_fit").json()["lease"]
    assert nxt["subnet"] == "10.1.1.0/24"
    got = lease(client, prefixlen=25, strategy="lowest").json()["lease"]
    assert got["subnet"] == "10.1.2.0/25"
    # 可区分布局（192.168.0.0/16 池）：占用高地址小块 192.168.0.192/26 后，
    # 空闲块含高位小块 192.168.0.128/26 与低位大块 192.168.0.0/25
    client.post("/routes", json={"prefix": "192.168.0.192/26", "endpoint": "echo-b"})
    # best_fit：先消化最小可容纳块 → 高位小块 192.168.0.128/26，大块保持完整
    bf = lease(client, pool="192.168.0.0/16", prefixlen=26,
               strategy="best_fit").json()["lease"]
    assert bf["subnet"] == "192.168.0.128/26"
    # best_fit 划拨后低位 /25 整块仍完整，紧接着可满足一笔 /25 大子网申请
    keep = lease(client, pool="192.168.0.0/16", prefixlen=25,
                 strategy="best_fit").json()["lease"]
    assert keep["subnet"] == "192.168.0.0/25"
    # 复位到同一初始布局后用 lowest：取全局地址最低候选 → 低位大块内 192.168.0.0/26
    client.post("/admin/reset")
    client.post("/routes", json={"prefix": "192.168.0.192/26", "endpoint": "echo-b"})
    lw = lease(client, pool="192.168.0.0/16", prefixlen=26,
               strategy="lowest").json()["lease"]
    assert lw["subnet"] == "192.168.0.0/26"
    # 对照：lowest 先切了低位大块，同布局下再申请 /25 只能落到更高的 192.168.1.0/25
    after = lease(client, pool="192.168.0.0/16", prefixlen=25,
                  strategy="lowest").json()["lease"]
    assert after["subnet"] == "192.168.1.0/25"


def test_probe_actual_reply_endpoint_after_lease(client):
    ls = lease(client, prefixlen=24, endpoint="echo-b").json()["lease"]
    # 池内未领用地址仍走池路由 echo-a；领用子网内地址走新路由 echo-b
    p1 = client.post("/probes", json={"target": "10.1.0.5"}).json()["probe"]
    assert p1["matched_prefix"] == "10.1.0.0/24"
    assert p1["endpoint"] == "echo-b" and p1["replied_from"] == "echo-b"
    p2 = client.post("/probes", json={"target": "10.1.1.5"}).json()["probe"]
    assert p2["matched_prefix"] == "10.1.0.0/16"
    assert p2["endpoint"] == "echo-a" and p2["replied_from"] == "echo-a"
    # 用原探测接口核对实收端，且与领用记录一致
    assert p1["status"] == "confirmed"


def test_concurrent_leases_never_overlap(client):
    payload = {"pool": "10.1.0.0/16", "prefixlen": 24,
               "endpoint": "echo-b", "strategy": "lowest"}
    with httpx.Client(base_url=BASE, timeout=30) as c:
        c.post("/admin/reset")
        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
            futs = [pool.submit(lambda: c.post("/leases", json=payload))
                    for _ in range(256)]
            results = [f.result() for f in futs]
    statuses = [r.status_code for r in results]
    ok = [r for r in results if r.status_code == 201]
    # 池内正好 256 个 /24：全部成功，不应有 500
    assert set(statuses) <= {201, 409}
    assert len(ok) == 256
    subnets = [ipaddress.ip_network(r.json()["lease"]["subnet"]) for r in ok]
    assert len(set(subnets)) == 256  # 无重复
    # 两两不相交
    for i, a in enumerate(subnets):
        for b in subnets[i + 1:]:
            assert not a.overlaps(b)
    # 池已耗尽：再申请 → 409，原有记录与路由保持不变
    r = client.post("/leases", json=payload)
    assert r.status_code == 409 and "空闲整块" in r.json()["detail"]
    assert len(client.get("/leases").json()["leases"]) == 256
    assert len(committed_map(client)) == len(subnets) + 5  # 内置 5 条路由保留


def test_manual_route_change_conflict_with_lease(client):
    ls = lease(client, prefixlen=24, endpoint="echo-b").json()["lease"]
    subnet = ls["subnet"]
    before = committed_map(client)
    # 同下一跳的手工改路也不能让子网内地址改走别的前缀
    r = client.post("/routes", json={"prefix": subnet, "endpoint": "echo-b"})
    assert r.status_code == 409 and "已领用子网" in r.json()["detail"]
    # 换不同下一跳同样拒绝
    r = client.post("/routes", json={"prefix": subnet, "endpoint": "echo-a"})
    assert r.status_code == 409
    # 更具体的前缀同样拒绝
    r = client.post("/routes", json={"prefix": "10.1.0.0/25", "endpoint": "echo-a"})
    assert r.status_code == 409
    # 更粗的前缀不直接改变最长匹配结果，允许（沿用既有试改相交之外的语义）
    r = client.post("/routes", json={"prefix": "10.0.0.0/8", "endpoint": "echo-b"})
    assert r.status_code == 200
    # 试改同样受保护
    r = client.post("/trials", json={
        "prefix": subnet, "new_endpoint": "echo-a", "confirm_seconds": 10})
    assert r.status_code == 409
    # 子网内地址的最长匹配与下一跳未被任何拒绝/允许的操作改变
    p = client.post("/probes", json={"target": "10.1.0.9"}).json()["probe"]
    assert p["matched_prefix"] == subnet and p["endpoint"] == "echo-b"
    assert committed_map(client)[subnet] == "echo-b"
    assert before[subnet] == "echo-b"


def test_lease_trial_intersection_rules(client):
    # 在途试改与池相交 → 领用 409
    trial = client.post("/trials", json={
        "prefix": "10.1.0.0/16", "new_endpoint": "echo-b", "confirm_seconds": 20})
    assert trial.status_code == 201
    r = lease(client, prefixlen=24, expect=409)
    assert "试改" in r.json()["detail"]
    client.delete("/trials/current")
    # 领用后，试改与领用子网相交 → 409
    lease(client, prefixlen=24)
    r = client.post("/trials", json={
        "prefix": "10.1.0.0/24", "new_endpoint": "echo-a", "confirm_seconds": 20})
    assert r.status_code == 409
    # 不相交的试改照常发起（10.0.0.0/8 覆盖领用子网，会被保护拦截；
    # 改用完全不相交的 10.2.0.0/16）
    r = client.post("/trials", json={
        "prefix": "10.2.0.0/16", "new_endpoint": "echo-a", "confirm_seconds": 20})
    assert r.status_code == 201
    # 在途试改期间归还（与试改不相交的）领用子网 → 409 规则只针对相交；
    # 本领用子网 10.1.0.0/24 与试改 10.2.0.0/16 不相交，应正常归还并撤路由
    ls = client.get("/leases").json()["leases"][0]
    r = client.post(f"/leases/{ls['lease_id']}/return")
    assert r.status_code == 200
    assert ls["subnet"] not in committed_map(client)
    client.delete("/trials/current")
    # 再验证“在途试改相交 → 归还暂缓”：重新领用后对池本身发起试改
    ls2 = lease(client, prefixlen=24).json()["lease"]
    r = client.post("/trials", json={
        "prefix": "10.1.0.0/16", "new_endpoint": "echo-b", "confirm_seconds": 20})
    assert r.status_code == 201
    r = client.post(f"/leases/{ls2['lease_id']}/return")
    assert r.status_code == 409 and "试改" in r.json()["detail"]
    assert committed_map(client).get(ls2["subnet"]) == "echo-b"  # 路由未撤
    client.delete("/trials/current")


def test_return_and_reallocate_then_late_return_keeps_new_route(client):
    ls1 = lease(client, prefixlen=24, endpoint="echo-b", strategy="lowest").json()["lease"]
    sid = ls1["lease_id"]
    subnet = ls1["subnet"]
    # 凭编号归还，撤下对应路由
    r = client.post(f"/leases/{sid}/return")
    assert r.status_code == 200 and r.json()["lease"]["status"] == "returned"
    assert subnet not in committed_map(client)
    view = {x["lease_id"]: x for x in client.get("/leases").json()["leases"]}
    assert view[sid]["status"] == "returned"
    # 同段重新领用 → 新编号、新路由
    ls2 = lease(client, prefixlen=24, endpoint="echo-b", strategy="lowest").json()["lease"]
    assert ls2["lease_id"] != sid and ls2["subnet"] == subnet
    assert committed_map(client)[subnet] == "echo-b"
    # 迟到的旧编号归还 → 409，不能撤掉同段新领的路由
    r = client.post(f"/leases/{sid}/return")
    assert r.status_code == 409 and "重复归还" in r.json()["detail"]
    assert committed_map(client)[subnet] == "echo-b"
    assert client.get("/leases").json()["leases"][0]["status"] == "active"
    # 不存在的编号 → 404
    r = client.post("/leases/LS-999999-deadbeef/return")
    assert r.status_code == 404
    # 新编号正常归还
    r = client.post(f"/leases/{ls2['lease_id']}/return")
    assert r.status_code == 200 and subnet not in committed_map(client)


def test_returned_block_becomes_available_again(client):
    ls = lease(client, prefixlen=25, endpoint="echo-b", strategy="lowest").json()["lease"]
    assert ls["subnet"] == "10.1.0.0/25"
    client.post(f"/leases/{ls['lease_id']}/return")
    again = lease(client, prefixlen=25, endpoint="echo-b", strategy="lowest").json()["lease"]
    assert again["subnet"] == "10.1.0.0/25"  # 归还后空闲块可重新划拨


def test_fragmented_pool_lease_and_probe_verification(client):
    # 碎片池：先领用/预置若干块，再从碎片中划拨，探测核对实收端
    client.post("/routes", json={"prefix": "10.1.0.0/26", "endpoint": "echo-a"})
    l1 = lease(client, prefixlen=27, endpoint="echo-b").json()["lease"]
    # 10.1.0.0/26 已占，最低空闲 /27 是 10.1.0.64/27
    assert l1["subnet"] == "10.1.0.64/27"
    l2 = lease(client, prefixlen=27, endpoint="echo-b").json()["lease"]
    assert l2["subnet"] == "10.1.0.96/27"
    # 碎片里申请 /26：/26 对齐的整块只剩 10.1.0.128/26 起
    l3 = lease(client, prefixlen=26, endpoint="echo-b").json()["lease"]
    assert l3["subnet"] == "10.1.0.128/26"
    # 探测核对：三个网段各自的实收端
    p = client.post("/probes", json={"target": "10.1.0.65"}).json()["probe"]
    assert p["matched_prefix"] == "10.1.0.64/27" and p["replied_from"] == "echo-b"
    p = client.post("/probes", json={"target": "10.1.0.10"}).json()["probe"]
    assert p["matched_prefix"] == "10.1.0.0/26" and p["replied_from"] == "echo-a"
    p = client.post("/probes", json={"target": "10.1.0.150"}).json()["probe"]
    assert p["matched_prefix"] == "10.1.0.128/26" and p["replied_from"] == "echo-b"
    # .200 落在下一段尚未领用的区域，仍按池路由转发
    p = client.post("/probes", json={"target": "10.1.0.200"}).json()["probe"]
    assert p["matched_prefix"] == "10.1.0.0/16" and p["replied_from"] == "echo-a"
