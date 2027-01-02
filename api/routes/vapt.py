from __future__ import annotations

import asyncio

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from api.scope_store import LabModeDenied, PluginDenied, TargetDenied, require_lab, require_target
from api.vapt_pipeline import compare_results, latest_report_results, run_all, write_report

router = APIRouter()


class VaptBody(BaseModel):
    target: str = Field(min_length=1)
    verify: bool = False


@router.post("/vapt/run")
async def vapt_run(body: VaptBody):
    target = body.target.strip()
    try:
        require_lab("VAPT assessment")
        require_target(target)
    except (LabModeDenied, TargetDenied, PluginDenied) as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    previous = await asyncio.to_thread(latest_report_results) if body.verify else []
    level = "high" if body.verify else "low"
    results = await asyncio.to_thread(run_all, target, level)
    if body.verify:
        results = compare_results(previous, results)
    report = await asyncio.to_thread(write_report, target, results)
    confirmed = sum(1 for r in results if r["confidence"] == "confirmed")
    return {"target": target, "confirmed": confirmed, "total": len(results),
            "verify": body.verify, "results": results, "report_path": str(report),
            "pdf_report_path": str(report.with_suffix(".pdf"))}
