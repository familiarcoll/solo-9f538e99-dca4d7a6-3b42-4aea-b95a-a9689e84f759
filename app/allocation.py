"""CIDR 空闲块查找与子网划拨（纯整数/CIDR 运算，不逐个扫描地址）。

地址池 ``pool`` 内的“已占用”来源：
- 比地址池更具体、且与池相交的正式/有效路由（即使下一跳与申请相同也算占用）；
- 尚未归还的领用子网；
- 在途试改前缀（与池相交的部分按占用处理，沿用试改相交限制）。

划拨策略（接口显式声明）：
- ``lowest``：所有可容纳申请的空闲块中，取网络地址最低的候选子网；
- ``best_fit``（默认）：先取能容纳申请的最小空闲整块（地址数最少，前缀最长），
  再在该块内取最低地址，为以后的大子网尽量保留大空闲块。
"""
from __future__ import annotations

import ipaddress

STRATEGIES = ("best_fit", "lowest")
DEFAULT_STRATEGY = "best_fit"


def _range_to_cidrs(start: int, end: int) -> list[ipaddress.IPv4Network]:
    """把闭区间整数地址段转换为最少数量的对齐 CIDR 列表。"""
    out: list[ipaddress.IPv4Network] = []
    while start <= end:
        # 以 start 为界能对齐的最大块，同时不超过剩余长度
        align = start & -start if start > 0 else end - start + 1
        size = min(align, end - start + 1)
        size = 2 ** (size.bit_length() - 1)  # 不超过 size 的最大 2 的幂
        prefixlen = 33 - size.bit_length()
        out.append(ipaddress.IPv4Network((start, prefixlen), strict=False))
        start += size
    return out


def free_blocks(
    pool: ipaddress.IPv4Network,
    occupied: list[ipaddress.IPv4Network],
) -> list[ipaddress.IPv4Network]:
    """返回池内扣除所有占用网络后的空闲 CIDR 块（已合并、按地址升序）。

    占用网络可以与池部分相交、相等或为池的超网，统一用整数区间差集处理，
    全程不枚举主机地址。
    """
    ranges = [(int(pool.network_address), int(pool.broadcast_address))]
    # 先处理大前缀（粗的）再处理小前缀，结果与顺序无关，仅减少中间碎片
    for occ in sorted(occupied, key=lambda n: n.prefixlen):
        o_start = max(int(occ.network_address), int(pool.network_address))
        o_end = min(int(occ.broadcast_address), int(pool.broadcast_address))
        if o_start > o_end:
            continue  # 与池不相交
        new_ranges: list[tuple[int, int]] = []
        for s, e in ranges:
            if o_end < s or o_start > e:
                new_ranges.append((s, e))
                continue
            if s < o_start:
                new_ranges.append((s, o_start - 1))
            if o_end < e:
                new_ranges.append((o_end + 1, e))
        ranges = new_ranges
    blocks = [b for s, e in ranges for b in _range_to_cidrs(s, e)]
    return sorted(
        ipaddress.collapse_addresses(blocks),
        key=lambda n: int(n.network_address),
    )


def allocate(
    pool: ipaddress.IPv4Network,
    prefixlen: int,
    occupied: list[ipaddress.IPv4Network],
    strategy: str = DEFAULT_STRATEGY,
) -> ipaddress.IPv4Network | None:
    """在空闲块中划拨一个 ``prefixlen`` 子网；无空闲整块时返回 None。"""
    if strategy not in STRATEGIES:
        raise ValueError(f"未知划拨策略 {strategy!r}，可选：{STRATEGIES}")
    blocks = [b for b in free_blocks(pool, occupied) if b.prefixlen <= prefixlen]
    if not blocks:
        return None
    if strategy == "best_fit":
        block = min(blocks, key=lambda b: (b.num_addresses, int(b.network_address)))
        return next(block.subnets(new_prefix=prefixlen))
    # lowest：空闲块按地址升序，最低地址块内的首个对齐子网即全局最低候选，
    # 不枚举块内全部子网（/8→/32 也不会退化）
    return next(blocks[0].subnets(new_prefix=prefixlen))
