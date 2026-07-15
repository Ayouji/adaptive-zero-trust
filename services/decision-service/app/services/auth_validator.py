import structlog
from jose import JWTError, jwt
from jose.backends import RSAKey

from app.config import settings
from app.models.schemas import AuthContext

logger = structlog.get_logger()


class AuthValidator:
    def __init__(self) -> None:
        self._jwks: dict | None = None

    async def fetch_jwks(self, client) -> dict:
        if self._jwks is not None:
            return self._jwks
        response = await client.get(settings.keycloak_jwks_url)
        response.raise_for_status()
        self._jwks = response.json()
        return self._jwks

    def _find_key(self, jwks: dict, kid: str | None) -> dict | None:
        for key in jwks.get("keys", []):
            if kid is None or key.get("kid") == kid:
                return key
        return None

    async def validate_token(self, token: str, client) -> AuthContext:
        if not token:
            return AuthContext(authenticated=False)

        if token.lower().startswith("bearer "):
            token = token[7:]

        try:
            header = jwt.get_unverified_header(token)
            jwks = await self.fetch_jwks(client)
            key_data = self._find_key(jwks, header.get("kid"))
            if not key_data:
                logger.warning("auth.jwks_key_not_found", kid=header.get("kid"))
                return AuthContext(authenticated=False)

            public_key = RSAKey(key_data, algorithm=header.get("alg", "RS256"))
            claims = jwt.decode(
                token,
                public_key,
                algorithms=[header.get("alg", "RS256")],
                audience=settings.keycloak_client_id,
                issuer=settings.keycloak_issuer,
                options={"verify_aud": False},
            )

            realm_access = claims.get("realm_access", {})
            roles = realm_access.get("roles", [])
            acr = claims.get("acr", "0")

            return AuthContext(
                authenticated=True,
                user_id=claims.get("sub"),
                username=claims.get("preferred_username"),
                email=claims.get("email"),
                roles=roles,
                mfa_verified=acr in ("1", "loa2", "loa3") or "otp" in claims.get("amr", []),
                step_up_completed=acr in ("loa2", "loa3"),
                acr=str(acr),
                token_jti=claims.get("jti"),
            )
        except JWTError as exc:
            logger.warning("auth.jwt_validation_failed", error=str(exc))
            return AuthContext(authenticated=False)
        except Exception as exc:
            logger.error("auth.keycloak_unreachable", error=str(exc))
            return AuthContext(authenticated=False)