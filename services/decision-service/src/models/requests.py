from pydantic import BaseModel, Field
from typing import Optional

class GatewayRequest(BaseModel):
    """
    Represents the payload coming from the Nginx Gateway.
    """
    uri: str = Field(..., description="The requested URI (e.g., /hr)")
    method: str = Field(..., description="HTTP Method (GET, POST, etc.)")
    client_ip: str = Field(..., description="IP address of the client")
    auth_header: Optional[str] = Field(None, description="Authorization header containing the JWT")
