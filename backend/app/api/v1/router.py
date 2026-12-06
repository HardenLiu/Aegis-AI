from fastapi import APIRouter

from app.api.v1.endpoints import (
    agents,
    assets,
    attack_surface,
    audit,
    auth,
    dashboard,
    evidence,
    knowledge,
    models,
    oob,
    policies,
    projects,
    reports,
    settings,
    tasks,
    tools,
    users,
    vulnerabilities,
    ws,
)

api_router = APIRouter()
api_router.include_router(auth.router)
api_router.include_router(users.router)
api_router.include_router(projects.router)
api_router.include_router(assets.router)
api_router.include_router(assets.asset_router)
api_router.include_router(tasks.router)
api_router.include_router(vulnerabilities.router)
api_router.include_router(attack_surface.router)
api_router.include_router(tools.router)
api_router.include_router(models.router)
api_router.include_router(policies.router)
api_router.include_router(agents.router)
api_router.include_router(reports.router)
api_router.include_router(knowledge.router)
api_router.include_router(audit.router)
api_router.include_router(settings.router)
api_router.include_router(dashboard.router)
api_router.include_router(evidence.router)
api_router.include_router(oob.router)
api_router.include_router(ws.router)
