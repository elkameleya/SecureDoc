
from pydantic import BaseModel, ConfigDict

from app.database.models import RoleEnum


class RoleUpdateRequest(BaseModel):
    role: RoleEnum


class UserResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    username: str
    email: str
    role: RoleEnum
    is_active: bool
