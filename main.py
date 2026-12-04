from fastapi import FastAPI, HTTPException, Security, Depends, File, Form, UploadFile, Query, Request
from fastapi.responses import StreamingResponse, JSONResponse, Response
from fastapi.exceptions import RequestValidationError
from starlette.datastructures import Headers
from sqlalchemy import text
from fastapi.security.api_key import APIKeyHeader
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, ConfigDict, Field
import whois
from email_validator import validate_email, EmailNotValidError
import os
import secrets
import hashlib
import hmac
import io
import ipaddress
import re

import httpx
from PIL import Image
import json
import zipfile
import asyncio
import time
from typing import Optional, Any
from dotenv import load_dotenv

from core import (
    checar_cache_analise, 
    orquestrar_coleta_dados_url, 
    analisar_com_ia, 
    analisar_texto_ia,
    analisar_arquivo_ia,
    extrair_url,
    desencurtar_link,
    validar_seguranca_url,
    extrair_veredito_e_score,
    limpar_dominio,
    checar_dominio_blacklist,
    salvar_feedback,
    registrar_log
)
from database.db import SessionLocal
from database.models import DatasetItem, Feedback, Usuario, DomainList, MasterSession, SecurityRateBucket
from media_authenticity import (
    IMAGE_MIME_TYPES,
    MAX_IMAGE_UPLOAD_BYTES,
    analyze_media,
    download_public_media,
)

# Carrega variáveis de ambiente
load_dotenv()

API_KEY_NAME = "x-api-key"
api_key_header = APIKeyHeader(name=API_KEY_NAME, auto_error=False)

def get_api_key(request: Request, api_key_header: Optional[str] = Security(api_key_header)):
    expected = os.getenv("API_KEY_SECRET", "").strip()
    dev_bypass = (
        os.getenv("APP_ENV", "production").lower() in {"development", "test"}
        and os.getenv("REQUIRE_API_KEY", "true").lower() == "false"
    )
    if not expected:
        if not dev_bypass:
            raise HTTPException(status_code=503, detail="API não configurada com segurança.")
        return True
    if not api_key_header or not secrets.compare_digest(
        api_key_header.strip().encode(), expected.encode()
    ):
        raise HTTPException(status_code=403, detail="Chave de API ausente ou inválida.")
    if request.url.path in {"/api/v1/analyze", "/api/v1/analyze-text", "/api/v1/analyze-file",
                            "/api/v1/check-password", "/api/v1/feedback", "/check-domain", "/check-email"}:
        _consume_rate_budget("public", _client_host(request), expected.encode(), 60, 120)
    return True

app = FastAPI(
    title="É Golpe? - IA Contra Fraude API", 
    description="API para detecção de fraudes, verificação de segurança, OCR de prints e checagem de vazamentos.",
    version="2.0.0"
)

MAX_PUBLIC_UPLOAD_BYTES = 20 * 1024 * 1024
MAX_FORM_OVERHEAD = 64 * 1024


class RequestBodyLimit:
    """Cap inbound bodies even when Content-Length is absent or inaccurate."""
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["method"] not in {"POST", "PUT", "PATCH", "DELETE"}:
            return await self.app(scope, receive, send)
        path = scope["path"]
        default_limit = 96 * 1024
        limit = {
            "/api/v1/analyze-file": MAX_PUBLIC_UPLOAD_BYTES + MAX_FORM_OVERHEAD,
            "/api/v1/master/media-authenticity": MAX_IMAGE_UPLOAD_BYTES + MAX_FORM_OVERHEAD,
        }.get(path, default_limit)
        claimed = Headers(scope=scope).get("content-length")
        if claimed is not None and (not claimed.isascii() or not claimed.isdigit() or len(claimed) > 10):
            return await JSONResponse({"detail": "Tamanho inválido."}, status_code=400)(scope, receive, send)
        if claimed is not None and int(claimed) > limit:
            return await JSONResponse({"detail": "Corpo da requisição excede o limite."}, status_code=413)(scope, receive, send)
        size = 0

        async def limited_receive():
            nonlocal size
            message = await receive()
            size += len(message.get("body", b""))
            if size > limit:
                raise HTTPException(status_code=413, detail="Corpo da requisição excede o limite.")
            return message

        await self.app(scope, limited_receive, send)


@app.middleware("http")
async def prevent_sensitive_caching(request: Request, call_next):
    response = await call_next(request)
    if request.url.path.startswith("/api/v1/") or request.url.path in {"/check-email", "/check-domain"}:
        response.headers["Cache-Control"] = "no-store"
    return response


app.add_middleware(RequestBodyLimit)


@app.exception_handler(RequestValidationError)
async def invalid_request(_request: Request, _error: RequestValidationError):
    # Never include echoed request bodies, especially old clients sending passwords.
    return JSONResponse({"detail": "Dados da requisição inválidos."}, status_code=422)


cors_origins = [
    origin.strip()
    for origin in os.environ.get(
        "CORS_ALLOWED_ORIGINS",
        "https://fraude.servicos.ia.br,https://servicos.ia.br,https://servicos-ia.asilvamaia.chatgpt.site",
    ).split(",")
    if origin.strip()
]
app.add_middleware(
    CORSMiddleware,
    allow_origins=cors_origins,
    allow_origin_regex=os.environ.get(
        "CORS_ALLOWED_ORIGIN_REGEX",
        r"^(chrome-extension|moz-extension)://.+$",
    ),
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

# --- Modelos de Dados ---
class AnalyzeRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=8000, description="Link ou texto de mensagem a ser analisado")
    source: Optional[str] = Field("web", max_length=40, description="Origem da requisição (web, extension, api)")

class AnalyzeTextRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=8000, description="Texto da mensagem suspeita (SMS, WhatsApp, e-mail)")
    source: Optional[str] = Field("web", max_length=40, description="Origem da requisição")

class EmailRequest(BaseModel):
    email: str = Field(..., min_length=3, max_length=254)

class DomainRequest(BaseModel):
    domain: str = Field(..., min_length=3, max_length=253, pattern=r"^[A-Za-z0-9.-]+$")

class PasswordCheckRequest(BaseModel):
    model_config = ConfigDict(extra='forbid')
    prefix: str = Field(..., pattern=r"^[0-9A-F]{5}$")

class FeedbackRequest(BaseModel):
    input_usuario: str = Field(..., max_length=8000)
    output_ia: str = Field(..., max_length=16000)
    avaliacao: str = Field(..., max_length=64, description="Gostei, NaoGostei, ou detalhe")

class MasterLoginRequest(BaseModel):
    password: str = Field(..., min_length=1, max_length=256)

class MasterDomainRequest(BaseModel):
    domain: str = Field(..., min_length=3, max_length=253)
    list_type: str = Field(..., pattern="^(whitelist|blacklist)$")

MASTER_COOKIE_HEADER = "x-master-session"
master_session_header = APIKeyHeader(name=MASTER_COOKIE_HEADER, auto_error=False)
MASTER_SESSION_TTL = 8 * 60 * 60


def _client_host(request: Request) -> str:
    # Only the trusted ASGI server/proxy can set request.client. Do not consume
    # arbitrary HTTP headers here. An unknown peer shares a conservative bucket.
    try:
        return str(ipaddress.ip_address(request.client.host)) if request.client else "unknown"
    except ValueError:
        return "unknown"


def _master_secret() -> bytes:
    value = os.getenv("ADMIN_SESSION_SECRET", "").strip().encode()
    api_key = os.getenv("API_KEY_SECRET", "").strip().encode()
    if len(value) < 32 or (api_key and secrets.compare_digest(value, api_key)):
        raise HTTPException(status_code=503, detail="Acesso administrativo não configurado.")
    return value


def _operation_digest(scope: str, identity: str, key: bytes) -> str:
    return hmac.new(key, f"{scope}:{identity}".encode(), hashlib.sha256).hexdigest()


def _consume_rate_budget(scope: str, identity: str, secret: bytes, window: int, maximum: int):
    now = int(time.time())
    epoch = now - now % window
    key = _operation_digest(scope, identity, secret)
    try:
        with SessionLocal.begin() as db:
            # Shared and atomic in PostgreSQL and supported SQLite versions.
            # If persistence is unavailable the protected action fails closed.
            changed = db.execute(text("""
                INSERT INTO security_rate_buckets (bucket_key, bucket_epoch, attempts)
                VALUES (:key, :epoch, 1)
                ON CONFLICT (bucket_key, bucket_epoch) DO UPDATE
                SET attempts = security_rate_buckets.attempts + 1
                WHERE security_rate_buckets.attempts < :maximum
            """), {"key": key, "epoch": epoch, "maximum": maximum}).rowcount
            if secrets.randbelow(256) == 0:
                db.query(SecurityRateBucket).filter(SecurityRateBucket.bucket_epoch < now - 3600).delete()
        if not changed:
            raise HTTPException(
                status_code=429, detail="Muitas requisições. Tente novamente mais tarde.",
                headers={"Retry-After": str(epoch + window - now)},
            )
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(status_code=503, detail="Proteção de acesso indisponível.")


def _issue_master_session() -> str:
    key = _master_secret()
    token = secrets.token_urlsafe(32)
    expires = int(time.time()) + MASTER_SESSION_TTL
    try:
        with SessionLocal.begin() as db:
            db.query(MasterSession).filter(MasterSession.expires_at_epoch <= int(time.time())).delete()
            db.add(MasterSession(token_digest=_operation_digest("session", token, key), expires_at_epoch=expires))
    except Exception:
        raise HTTPException(status_code=503, detail="Acesso administrativo indisponível.")
    return token


def require_master_session(token: Optional[str] = Security(master_session_header)) -> str:
    if not token or not re.fullmatch(r"[A-Za-z0-9_-]{43}", token):
        raise HTTPException(status_code=401, detail="Sessão administrativa necessária.")
    digest = _operation_digest("session", token, _master_secret())
    try:
        with SessionLocal() as db:
            session = db.get(MasterSession, digest)
            valid = session is not None and session.expires_at_epoch > int(time.time())
    except Exception:
        raise HTTPException(status_code=503, detail="Acesso administrativo indisponível.")
    if not valid:
        raise HTTPException(status_code=401, detail="Sessão inválida ou expirada.")
    return digest


def _verify_master_password(password: str) -> bool:
    password_hash = os.getenv("ADMIN_PASS_HASH", "").strip()
    if not password_hash:
        raise HTTPException(status_code=503, detail="Acesso administrativo não configurado.")
    try:
        import bcrypt
        encoded = password.encode()
        return len(encoded) <= 72 and bcrypt.checkpw(encoded, password_hash.encode())
    except (ValueError, TypeError):
        return False


def _serialize_datetime(value):
    return value.isoformat() if value else None

# --- Rotas Base ---

@app.get("/")
def home():
    return {
        "app": "É Golpe? (IA Contra Fraude)",
        "status": "online",
        "version": "2.0.0",
        "docs": "/docs"
    }

@app.get("/health")
@app.get("/api/v1/health")
def health_check():
    return {"status": "ok", "timestamp": str(time.time())}

# --- Rota Principal de Análise Unificada (Link ou Texto) ---

@app.post("/api/v1/analyze")
async def analyze_content(data: AnalyzeRequest, api_key: Any = Depends(get_api_key)):
    """
    Analisa um link ou mensagem de texto usando IA, bases globais de phishing e regras de segurança.
    """
    texto = data.text.strip()
    if not texto:
        raise HTTPException(status_code=400, detail="Texto ou URL não informado.")

    url = extrair_url(texto)
    meta = {"origem": data.source or "API"}
    
    if url:
        if "://" not in url:
            url = "http://" + url

        # 1. Trata URL com protecao preventiva contra SSRF
        seguro_tecnico_ini, motivo_ini, url_ini_validada = await asyncio.to_thread(validar_seguranca_url, url)
        if not seguro_tecnico_ini:
            if "DNS_FAIL" in (motivo_ini or ""):
                fallback_block = f"**Veredito:** :orange[**SITE OFFLINE**]\n\n🛡️ **Nível de Segurança:** 0/100\n\n**Análise:** Não foi possível conectar ao endereço informado ({url}). O domínio pode não existir, o servidor está desligado ou o site foi desativado.\n\n**Ação:** Tenha cautela redobrada caso tenha recebido este endereço em mensagens suspeitas."
            else:
                fallback_block = "**Veredito:** :red[**PERIGO (BLOQUEADO)**]\n\n🛡️ **Nível de Segurança:** 0/100\n\n**Análise:** O endereço fornecido foi bloqueado por segurança técnica.\n\n**Ação:** NÃO ACESSE este endereço."
            info = extrair_veredito_e_score(fallback_block)
            return {
                "status": "success",
                "cached": False,
                "type": "url",
                "url": url,
                "resolved_url": url,
                "verdict": info["veredito"],
                "score": info["score"],
                "level": info["nivel"],
                "icon": info["icone"],
                "analysis": fallback_block
            }

        url_final, _redirected = await asyncio.to_thread(desencurtar_link, url_ini_validada)
        seguro_tecnico, motivo, url_validada = await asyncio.to_thread(validar_seguranca_url, url_final)
        
        if not seguro_tecnico:
            if "DNS_FAIL" in (motivo or ""):
                fallback_block = f"**Veredito:** :orange[**SITE OFFLINE**]\n\n🛡️ **Nível de Segurança:** 0/100\n\n**Análise:** Não foi possível conectar ao endereço de destino ({url_final}). O site pode estar temporariamente fora do ar ou ter sido desativado.\n\n**Ação:** Tenha cautela redobrada."
            else:
                fallback_block = "**Veredito:** :red[**PERIGO (BLOQUEADO)**]\n\n🛡️ **Nível de Segurança:** 0/100\n\n**Análise:** O endereço fornecido foi bloqueado por segurança técnica.\n\n**Ação:** NÃO ACESSE este endereço."
            info = extrair_veredito_e_score(fallback_block)
            return {
                "status": "success",
                "cached": False,
                "type": "url",
                "url": url,
                "resolved_url": url_final,
                "verdict": info["veredito"],
                "score": info["score"],
                "level": info["nivel"],
                "icon": info["icone"],
                "analysis": fallback_block
            }
            
        url_final = url_validada
        domain_clean = limpar_dominio(url_final)

        # 2. Check imediato de Blacklist
        if await asyncio.to_thread(checar_dominio_blacklist, domain_clean):
            analysis_text = f"**Veredito:** :red[**GOLPE**]\n\n🛡️ **Nível de Segurança:** 0/100\n\n**Análise:**\nEste domínio ({domain_clean}) foi identificado no banco de dados de ameaças ativas e sites maliciosos.\n\n**Ação:**\n- 🚫 NÃO ACESSE este site.\n- Bloqueie o remetente."
            info = extrair_veredito_e_score(analysis_text)
            return {
                "status": "success",
                "cached": False,
                "type": "url",
                "url": url,
                "resolved_url": url_final,
                "verdict": info["veredito"],
                "score": info["score"],
                "level": info["nivel"],
                "icon": info["icone"],
                "analysis": analysis_text
            }

        try:
            cache_analise, _ = await asyncio.to_thread(checar_cache_analise, url_final)
            if cache_analise:
                info = extrair_veredito_e_score(cache_analise)
                return {
                    "status": "success",
                    "cached": True,
                    "type": "url",
                    "url": url,
                    "resolved_url": url_final,
                    "verdict": info["veredito"],
                    "score": info["score"],
                    "level": info["nivel"],
                    "icon": info["icone"],
                    "analysis": cache_analise
                }
            
            dados = await orquestrar_coleta_dados_url(url_final)
            analise = await analisar_com_ia(url_final, dados, origem="api", metadados=meta)
            info = extrair_veredito_e_score(analise)
            
            return {
                "status": "success",
                "cached": False,
                "type": "url",
                "url": url,
                "resolved_url": url_final,
                "verdict": info["veredito"],
                "score": info["score"],
                "level": info["nivel"],
                "icon": info["icone"],
                "analysis": analise
            }
        except Exception as e:
            registrar_log("Erro na análise de URL da API.", "ERRO")
            raise HTTPException(status_code=500, detail="Erro interno na análise da URL.")
    else:
        # 2. Trata Texto Puro (SMS, WhatsApp, etc)
        try:
            cache_analise, _ = await asyncio.to_thread(checar_cache_analise, texto)
            if cache_analise:
                info = extrair_veredito_e_score(cache_analise)
                return {
                    "status": "success",
                    "cached": True,
                    "type": "text",
                    "verdict": info["veredito"],
                    "score": info["score"],
                    "level": info["nivel"],
                    "icon": info["icone"],
                    "analysis": cache_analise
                }
                
            analise = await asyncio.to_thread(analisar_texto_ia, texto, "api", meta)
            info = extrair_veredito_e_score(analise)
            
            return {
                "status": "success",
                "cached": False,
                "type": "text",
                "verdict": info["veredito"],
                "score": info["score"],
                "level": info["nivel"],
                "icon": info["icone"],
                "analysis": analise
            }
        except Exception as e:
            registrar_log("Erro na análise de texto da API.", "ERRO")
            raise HTTPException(status_code=500, detail="Erro interno na análise do texto.")

# --- Rota Específica para Texto / SMS ---

@app.post("/api/v1/analyze-text")
async def analyze_text(data: AnalyzeTextRequest, api_key: Any = Depends(get_api_key)):
    """
    Analisa texto de mensagens suspeitas (SMS, WhatsApp, Notificações Judiciais, etc).
    """
    texto = data.text.strip()
    if not texto:
        raise HTTPException(status_code=400, detail="Texto não informado.")
        
    meta = {"origem": data.source or "API (Texto)"}
    try:
        cache_analise, _ = await asyncio.to_thread(checar_cache_analise, texto)
        if cache_analise:
            info = extrair_veredito_e_score(cache_analise)
            return {
                "status": "success",
                "cached": True,
                "verdict": info["veredito"],
                "score": info["score"],
                "level": info["nivel"],
                "icon": info["icone"],
                "analysis": cache_analise
            }
            
        analise = await asyncio.to_thread(analisar_texto_ia, texto, "api", meta)
        info = extrair_veredito_e_score(analise)
        return {
            "status": "success",
            "cached": False,
            "verdict": info["veredito"],
            "score": info["score"],
            "level": info["nivel"],
            "icon": info["icone"],
            "analysis": analise
        }
    except Exception as e:
        registrar_log("Erro analyze-text API.", "ERRO")
        raise HTTPException(status_code=500, detail="Erro ao analisar mensagem.")

# --- Rota para Upload de Imagens (OCR) e PDFs Jurídicos ---

def _validate_public_upload(data: bytes, mime_type: str):
    if mime_type == "application/pdf":
        if not data.startswith(b"%PDF-"):
            raise HTTPException(status_code=415, detail="O conteúdo não é um PDF válido.")
        return
    expected = {"image/jpeg": "JPEG", "image/png": "PNG", "image/webp": "WEBP"}.get(mime_type)
    try:
        with Image.open(io.BytesIO(data)) as image:
            if image.format != expected or image.width * image.height > 25_000_000:
                raise ValueError
            image.verify()
    except Exception:
        raise HTTPException(status_code=415, detail="Imagem inválida ou acima do limite de resolução.")


@app.post("/api/v1/analyze-file")
async def analyze_file(
    file: UploadFile = File(...),
    source: Optional[str] = Query("web", max_length=40),
    api_key: Any = Depends(get_api_key)
):
    mime_type = (file.content_type or "").split(";", 1)[0].lower()
    if mime_type not in IMAGE_MIME_TYPES | {"application/pdf"}:
        raise HTTPException(status_code=415, detail="Envie uma imagem PNG, JPG, WEBP ou um PDF.")
    file_bytes = await file.read(MAX_PUBLIC_UPLOAD_BYTES + 1)
    if len(file_bytes) > MAX_PUBLIC_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="Arquivo excede o limite de 20 MB.")
    await asyncio.to_thread(_validate_public_upload, file_bytes, mime_type)
    try:
        analise = await analisar_arquivo_ia(file_bytes, mime_type, origem="api", metadados={"origem": source or "API"})
        info = extrair_veredito_e_score(analise)
        return {"status": "success", "mime_type": mime_type, "verdict": info["veredito"],
                "score": info["score"], "level": info["nivel"], "icon": info["icone"], "analysis": analise}
    except Exception:
        registrar_log("Falha no processamento de arquivo pela API.", "ERRO")
        raise HTTPException(status_code=500, detail="Falha no processamento do arquivo.")


# --- Verificação de Vazamento de Senhas (Have I Been Pwned) ---

async def _password_range(prefix: str) -> str:
    records = bytearray()
    async with httpx.AsyncClient(timeout=8, follow_redirects=False, trust_env=False) as client:
        async with client.stream("GET", f"https://api.pwnedpasswords.com/range/{prefix}", headers={
            "Add-Padding": "true", "User-Agent": "EGolpe-PwnedPasswords",
        }) as result:
            result.raise_for_status()
            async for chunk in result.aiter_bytes():
                if len(records) + len(chunk) > 1024 * 1024:
                    raise ValueError("Unexpected upstream response size")
                records.extend(chunk)
    suffixes = records.decode("ascii").splitlines()
    if not suffixes or any(not re.fullmatch(r"[0-9A-F]{35}:[0-9]{1,15}", line) for line in suffixes):
        raise ValueError("Unexpected upstream range format")
    return "\n".join(suffixes)


@app.post("/api/v1/check-password")
async def check_password_leak(data: PasswordCheckRequest, api_key: Any = Depends(get_api_key)):
    """The browser sends a hash prefix only and compares returned suffixes locally."""
    try:
        suffixes = await asyncio.wait_for(_password_range(data.prefix), timeout=10)
    except (ValueError, httpx.HTTPError, asyncio.TimeoutError):
        raise HTTPException(status_code=503, detail="Consulta indisponível; resultado inconclusivo.")
    return JSONResponse({"status": "success", "suffixes": suffixes}, headers={"Cache-Control": "no-store"})


# --- Validação de E-mail e Domínio ---

@app.post("/check-email")
def check_email(data: EmailRequest, api_key: Any = Depends(get_api_key)):
    """
    Verifica se o formato do e-mail é válido e se o domínio aceita e-mails.
    """
    try:
        valid = validate_email(data.email, check_deliverability=True)
        return {
            "status": "valid",
            "email_normalized": valid.normalized,
            "domain": valid.domain
        }
    except EmailNotValidError as e:
        return {"status": "invalid", "reason": "E-mail inválido ou domínio indisponível."}

@app.post("/check-domain")
def check_domain(data: DomainRequest, api_key: Any = Depends(get_api_key)):
    """
    Realiza uma consulta WHOIS básica no domínio.
    """
    try:
        domain_info = whois.whois(data.domain)
        return {
            "domain": data.domain,
            "registrar": domain_info.registrar,
            "creation_date": domain_info.creation_date,
            "expiration_date": domain_info.expiration_date
        }
    except Exception as e:
        raise HTTPException(status_code=400, detail="Erro ao consultar domínio.")

# --- Feedback e Estatísticas do Sistema ---

@app.post("/api/v1/feedback")
def submit_feedback(data: FeedbackRequest, api_key: Any = Depends(get_api_key)):
    try:
        salvar_feedback(data.input_usuario, data.output_ia, data.avaliacao)
        return {"status": "success", "message": "Feedback registrado com sucesso!"}
    except Exception as e:
        raise HTTPException(status_code=503, detail="Não foi possível registrar o feedback.")

@app.get("/api/v1/stats")
def get_stats(api_key: Any = Depends(get_api_key)):
    db = SessionLocal()
    try:
        total_analises = db.query(DatasetItem).count()
        total_usuarios = db.query(Usuario).count()
        total_feedbacks = db.query(Feedback).count()
        
        return {
            "total_analises": total_analises,
            "total_usuarios": total_usuarios,
            "total_feedbacks": total_feedbacks,
            "status": "operacional"
        }
    except Exception as e:
        raise HTTPException(status_code=503, detail="Estatísticas indisponíveis.")
    finally:
        db.close()

# --- Administração protegida ---

@app.post("/api/v1/master/login")
def master_login(data: MasterLoginRequest, request: Request, api_key: Any = Depends(get_api_key)):
    key = _master_secret()
    _consume_rate_budget("login-global", "all", key, 15 * 60, 30)
    _consume_rate_budget("login-client", _client_host(request), key, 15 * 60, 5)
    if not _verify_master_password(data.password):
        raise HTTPException(status_code=401, detail="Credenciais inválidas.")
    return JSONResponse(
        {"status": "authenticated", "token": _issue_master_session(), "expires_in": MASTER_SESSION_TTL},
        headers={"Cache-Control": "no-store"},
    )


@app.post("/api/v1/master/logout", status_code=204)
def master_logout(digest: str = Depends(require_master_session), api_key: Any = Depends(get_api_key)):
    try:
        with SessionLocal.begin() as db:
            db.query(MasterSession).filter_by(token_digest=digest).delete()
    except Exception:
        raise HTTPException(status_code=503, detail="Não foi possível revogar a sessão.")
    return Response(status_code=204, headers={"Cache-Control": "no-store"})


@app.get("/api/v1/master/session")
def master_session(_: Any = Depends(require_master_session), api_key: Any = Depends(get_api_key)):
    return {"authenticated": True}

@app.get("/api/v1/master/summary")
def master_summary(_: Any = Depends(require_master_session), api_key: Any = Depends(get_api_key)):
    db = SessionLocal()
    try:
        return {
            "analyses": db.query(DatasetItem).count(),
            "feedbacks": db.query(Feedback).count(),
            "whitelist": db.query(DomainList).filter(DomainList.list_type == "whitelist").count(),
            "blacklist": db.query(DomainList).filter(DomainList.list_type == "blacklist").count(),
        }
    finally:
        db.close()

@app.get("/api/v1/master/dataset")
def master_dataset(page: int = Query(1, ge=1), limit: int = Query(25, ge=1, le=100), _: Any = Depends(require_master_session), api_key: Any = Depends(get_api_key)):
    db = SessionLocal()
    try:
        total = db.query(DatasetItem).count()
        rows = db.query(DatasetItem).order_by(DatasetItem.id.desc()).offset((page - 1) * limit).limit(limit).all()
        return {"total": total, "page": page, "items": [{"id": row.id, "timestamp": _serialize_datetime(row.timestamp), "input": (row.dados_tecnicos or {}).get("input", "Conteúdo não identificado") if isinstance(row.dados_tecnicos, dict) else str(row.dados_tecnicos or "Conteúdo não identificado"), "output": row.analise_modelo or "Resultado não disponível", "metadata": row.metadados, "technical_data": row.dados_tecnicos} for row in rows]}
    finally:
        db.close()

@app.get("/api/v1/master/feedbacks")
def master_feedbacks(page: int = Query(1, ge=1), limit: int = Query(25, ge=1, le=100), _: Any = Depends(require_master_session), api_key: Any = Depends(get_api_key)):
    db = SessionLocal()
    try:
        total = db.query(Feedback).count()
        rows = db.query(Feedback).order_by(Feedback.id.desc()).offset((page - 1) * limit).limit(limit).all()
        return {"total": total, "page": page, "items": [{"id": row.id, "timestamp": _serialize_datetime(row.timestamp), "input": row.input_usuario, "output": row.output_ia, "rating": row.avaliacao} for row in rows]}
    finally:
        db.close()

@app.get("/api/v1/master/domains")
def master_domains(list_type: str = Query(..., pattern="^(whitelist|blacklist)$"), _: Any = Depends(require_master_session), api_key: Any = Depends(get_api_key)):
    db = SessionLocal()
    try:
        rows = db.query(DomainList).filter(DomainList.list_type == list_type).order_by(DomainList.id.desc()).all()
        return {"items": [{"id": row.id, "domain": row.domain, "list_type": row.list_type, "added_at": _serialize_datetime(row.added_at)} for row in rows]}
    finally:
        db.close()

@app.post("/api/v1/master/domains")
def master_add_domain(data: MasterDomainRequest, _: Any = Depends(require_master_session), api_key: Any = Depends(get_api_key)):
    domain = data.domain.strip().lower().removeprefix("https://").removeprefix("http://").split("/")[0]
    if not domain or "." not in domain or any(char.isspace() for char in domain):
        raise HTTPException(status_code=400, detail="Domínio inválido.")
    db = SessionLocal()
    try:
        existing = db.query(DomainList).filter(DomainList.domain == domain).first()
        if existing:
            existing.list_type = data.list_type
        else:
            db.add(DomainList(domain=domain, list_type=data.list_type))
        db.commit()
        return {"status": "saved", "domain": domain, "list_type": data.list_type}
    except Exception:
        db.rollback()
        raise HTTPException(status_code=400, detail="Não foi possível salvar o domínio.")
    finally:
        db.close()

@app.delete("/api/v1/master/domains/{domain_id}")
def master_delete_domain(domain_id: int, _: Any = Depends(require_master_session), api_key: Any = Depends(get_api_key)):
    db = SessionLocal()
    try:
        row = db.query(DomainList).filter(DomainList.id == domain_id).first()
        if not row:
            raise HTTPException(status_code=404, detail="Domínio não encontrado.")
        db.delete(row)
        db.commit()
        return {"status": "deleted"}
    finally:
        db.close()

@app.get("/api/v1/master/logs")
def master_logs(_: Any = Depends(require_master_session), api_key: Any = Depends(get_api_key)):
    try:
        from core import LOG_FILE
        if not LOG_FILE.exists():
            return {"lines": []}
        with open(LOG_FILE, "r", encoding="utf-8", errors="ignore") as handle:
            return {"lines": handle.readlines()[-200:]}
    except Exception:
        return {"lines": []}

@app.get("/api/v1/master/backup")
def master_backup(_: Any = Depends(require_master_session), api_key: Any = Depends(get_api_key)):
    buffer = io.BytesIO()
    db = SessionLocal()
    try:
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
            datasets = db.query(DatasetItem).all()
            feedbacks = db.query(Feedback).all()
            domains = db.query(DomainList).all()
            archive.writestr("dataset.json", json.dumps([{"id": row.id, "timestamp": _serialize_datetime(row.timestamp), "analysis": row.analise_modelo, "metadata": row.metadados, "technical_data": row.dados_tecnicos} for row in datasets], ensure_ascii=False, default=str))
            archive.writestr("feedbacks.json", json.dumps([{"id": row.id, "timestamp": _serialize_datetime(row.timestamp), "input": row.input_usuario, "output": row.output_ia, "rating": row.avaliacao} for row in feedbacks], ensure_ascii=False, default=str))
            archive.writestr("domains.json", json.dumps([{"id": row.id, "domain": row.domain, "list_type": row.list_type, "added_at": _serialize_datetime(row.added_at)} for row in domains], ensure_ascii=False, default=str))
    finally:
        db.close()
    buffer.seek(0)
    filename = f"egolpe_backup_{time.strftime('%Y%m%d_%H%M')}.zip"
    return StreamingResponse(buffer, media_type="application/zip", headers={"Content-Disposition": f'attachment; filename="{filename}"', "Cache-Control": "no-store"})


@app.post("/api/v1/master/media-authenticity")
async def master_media_authenticity(
    file: Optional[UploadFile] = File(None),
    media_url: Optional[str] = Form(None, max_length=2048),
    _: Any = Depends(require_master_session),
    api_key: Any = Depends(get_api_key),
):
    """Protótipo isolado para estimar se imagem ou vídeo contém sinais de IA."""
    if bool(file) == bool(media_url and media_url.strip()):
        raise HTTPException(status_code=400, detail="Envie uma imagem ou informe um link, mas não os dois.")

    try:
        if file:
            mime_type = (file.content_type or "").lower()
            if mime_type not in IMAGE_MIME_TYPES:
                raise ValueError("O upload aceita somente imagens JPG, PNG ou WEBP.")
            data = await file.read(MAX_IMAGE_UPLOAD_BYTES + 1)
            if len(data) > MAX_IMAGE_UPLOAD_BYTES:
                raise ValueError("A imagem excede o limite de 4 MB.")
            source = "upload"
        else:
            data, mime_type, resolved_url = await asyncio.to_thread(download_public_media, media_url.strip())
            source = resolved_url

        result = await asyncio.to_thread(analyze_media, data, mime_type, source)
        registrar_log(f"Detector de mídia IA executado: {mime_type} ({len(data)} bytes)", "INFO")
        return result
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Não foi possível validar a mídia informada.")
    except Exception as exc:
        registrar_log("Erro no detector de mídia IA.", "ERRO")
        raise HTTPException(status_code=500, detail="Não foi possível analisar a mídia neste momento.")

if __name__ == "__main__":
    import uvicorn
    port = int(os.environ.get("PORT", 8000))
    uvicorn.run(app, host="0.0.0.0", port=port)
