"""ChainSense FastAPI aggregator.

Run:  uvicorn servers.aggregator:app
Configuration comes from environment variables (see .env.example).
"""
import hashlib
import hmac
import logging
from contextlib import asynccontextmanager

from dotenv import load_dotenv
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from servers.service import AggregatorService, ApiError
from servers.settings import Settings

log = logging.getLogger("chainsense.api")


def _check_reader(request: Request, service):
    expected = service.settings.reader_token
    header = request.headers.get("authorization", "")
    if not expected or not header.startswith("Bearer "):
        raise ApiError(401, "unauthorized")
    given = header[len("Bearer "):].encode()
    if not hmac.compare_digest(hashlib.sha256(given).digest(),
                               hashlib.sha256(expected.encode()).digest()):
        raise ApiError(401, "unauthorized")


def create_app(service: AggregatorService = None) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app):
        if app.state.service is None:
            load_dotenv()
            app.state.service = AggregatorService.build(Settings.from_env())
        app.state.service.recover()
        yield

    app = FastAPI(title="ChainSense aggregator", lifespan=lifespan)
    app.state.service = service

    @app.exception_handler(ApiError)
    async def _api_error(request, exc: ApiError):
        return JSONResponse(status_code=exc.status, content=exc.body)

    @app.exception_handler(RequestValidationError)
    async def _validation_error(request, exc):
        # Do not echo the submitted body (it may contain sensor data).
        return JSONResponse(status_code=422, content={"error": "invalid request"})

    def svc(request: Request) -> AggregatorService:
        return request.app.state.service

    @app.post("/submit")
    async def submit(request: Request):
        try:
            body = await request.json()
        except Exception:
            raise ApiError(422, "invalid JSON") from None
        from starlette.concurrency import run_in_threadpool
        return await run_in_threadpool(svc(request).submit, body)

    @app.post("/verify")
    def verify(request: Request, batch_id: int, record_index: int):
        _check_reader(request, svc(request))
        return svc(request).verify(batch_id, record_index)

    @app.get("/batches/{batch_id}/proof")
    def proof(request: Request, batch_id: int, record_index: int):
        _check_reader(request, svc(request))
        return svc(request).proof(batch_id, record_index)

    @app.get("/domain")
    def domain(request: Request):
        return svc(request).domain.as_dict()

    @app.get("/stats")
    def stats(request: Request):
        return svc(request).stats()

    return app


app = create_app()
