from datetime import datetime
from pydantic import BaseModel, Field, ConfigDict, field_validator


class DocumentUpdate(BaseModel):
    title: str = Field(min_length=1, max_length=200)

    @field_validator("title")
    @classmethod
    def validate_title(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("Document title cannot be empty")
        return value


class DocumentResponse(BaseModel):
    id: int
    title: str
    filename: str
    content_type: str
    file_size: int
    owner_id: int
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)