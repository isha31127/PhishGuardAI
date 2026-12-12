from fastapi import APIRouter
from app.api_impl import router as feature_router
router = APIRouter()
router.include_router(feature_router)
