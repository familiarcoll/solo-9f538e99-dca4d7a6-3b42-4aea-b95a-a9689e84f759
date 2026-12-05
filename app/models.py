"""API 请求模型（/docs 表单带示例与下拉框）。"""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

from .allocation import DEFAULT_STRATEGY, STRATEGIES

EndpointName = Literal["echo-a", "echo-b"]
StrategyName = Literal[STRATEGIES]  # type: ignore[valid-type]


class TrialStart(BaseModel):
    prefix: str = Field(..., examples=["10.1.0.0/16"], description="要试改的已有前缀")
    new_endpoint: EndpointName = Field(..., description="试改后的下一跳（回显端）")
    confirm_seconds: int = Field(30, ge=1, le=600, description="确认时限（秒）")


class RouteChange(BaseModel):
    prefix: str = Field(..., examples=["192.168.0.0/16"], description="正式改动的前缀")
    endpoint: EndpointName = Field(..., description="新的下一跳（回显端）")


class ProbeRequest(BaseModel):
    target: str = Field(..., examples=["10.1.0.9"], description="探测目标 IPv4 地址")


class LeaseRequest(BaseModel):
    pool: str = Field(
        ..., examples=["10.1.0.0/16"],
        description="地址池：必须是正式表中已有的一条 IPv4 路由前缀",
    )
    prefixlen: int = Field(
        ..., ge=1, le=32, examples=[24],
        description="申请子网的前缀长度；须比地址池更具体（大于池前缀长度）",
    )
    endpoint: EndpointName = Field(
        ..., description="子网路由的下一跳（回显端）",
    )
    strategy: StrategyName = Field(
        DEFAULT_STRATEGY,
        description=(
            "空闲块划拨规则：best_fit=先取能容纳申请的最小空闲整块、块内取最低地址"
            "（默认，为大子网留空）；lowest=所有候选中直接取网络地址最低者"
        ),
    )
