import asyncio
import json
from datetime import datetime, timedelta
from typing import Optional, Set

import bcrypt
from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect, status
from fastapi.middleware.cors import CORSMiddleware
from jose import JWTError, jwt
from pydantic import BaseModel
from sqlalchemy import Column, DateTime, Integer, String, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import declarative_base

# Secret key for JWT (change this in production!)
SECRET_KEY = "your-secret-key-change-in-production"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 24 * 60  # 24 hours

# Hardcoded users with hashed passwords
USERS_DB = {
    "Emmanuel": bcrypt.hashpw(b"nina123", bcrypt.gensalt()).decode(),
    "Nina": bcrypt.hashpw(b"emmanuel123", bcrypt.gensalt()).decode(),
}


class LoginRequest(BaseModel):
    username: str
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str
    username: str


DATABASE_URL = "sqlite+aiosqlite:///./chat.db"

engine = create_async_engine(DATABASE_URL, future=True, echo=False)
AsyncSessionLocal = async_sessionmaker(engine, expire_on_commit=False)
Base = declarative_base()


class ChatMessage(Base):
    __tablename__ = "messages"

    id = Column(Integer, primary_key=True, index=True)
    sender = Column(String(64), nullable=False)
    message_text = Column(String, nullable=False)
    timestamp = Column(DateTime, default=datetime.utcnow, nullable=False)


async def init_db() -> None:
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)


async def save_message(sender: str, message_text: str) -> None:
    async with AsyncSessionLocal() as session:
        msg = ChatMessage(
            sender=sender,
            message_text=message_text,
            timestamp=datetime.utcnow(),
        )
        session.add(msg)
        await session.commit()


async def get_recent_messages(limit: int = 50):
    async with AsyncSessionLocal() as session:
        stmt = select(ChatMessage).order_by(ChatMessage.timestamp.desc()).limit(limit)
        result = await session.execute(stmt)
        rows = result.scalars().all()

    return [
        {
            "sender": row.sender,
            "content": row.message_text,
            "timestamp": row.timestamp.isoformat(),
        }
        for row in reversed(rows)
    ]


def parse_payload(text: str):
    try:
        payload = json.loads(text)
        if isinstance(payload, dict) and "sender" in payload and "content" in payload:
            return {
                "sender": str(payload["sender"]),
                "content": str(payload["content"]),
            }
    except json.JSONDecodeError:
        pass

    return {"sender": "Unknown", "content": text}


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify a password against its hash."""
    return bcrypt.checkpw(plain_password.encode(), hashed_password.encode())


def create_access_token(username: str, expires_delta: Optional[timedelta] = None) -> str:
    """Create a JWT access token."""
    if expires_delta:
        expire = datetime.utcnow() + expires_delta
    else:
        expire = datetime.utcnow() + timedelta(
            minutes=ACCESS_TOKEN_EXPIRE_MINUTES
        )
    to_encode = {"username": username, "exp": expire}
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt


def verify_token(token: str) -> Optional[str]:
    """Verify a JWT token and return the username."""
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username: str = payload.get("username")
        if username is None:
            return None
        return username
    except JWTError:
        return None



class ConnectionManager:
    def __init__(self):
        self.active_connections: Set[WebSocket] = set()
        self.lock = asyncio.Lock()

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        async with self.lock:
            self.active_connections.add(websocket)

    async def disconnect(self, websocket: WebSocket):
        async with self.lock:
            self.active_connections.discard(websocket)

    async def broadcast(self, message: str):
        async with self.lock:
            conns = list(self.active_connections)
        for ws in conns:
            try:
                await ws.send_text(message)
            except Exception:
                await self.disconnect(ws)


app = FastAPI()
manager = ConnectionManager()

# Allow CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.on_event("startup")
async def on_startup():
    await init_db()


@app.get("/")
async def root():
    return {"message": "FastAPI WebSocket chat server is running."}


@app.post("/login")
async def login(request: LoginRequest):
    """Login endpoint that returns a JWT token."""
    username = request.username.strip()
    password = request.password.strip()

    # Check if user exists
    if username not in USERS_DB:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
        )

    # Verify password
    if not verify_password(password, USERS_DB[username]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
        )

    # Create and return token
    access_token = create_access_token(username)
    return TokenResponse(
        access_token=access_token, token_type="bearer", username=username
    )


@app.websocket("/ws/{token}")
async def websocket_endpoint(websocket: WebSocket, token: str):
    """WebSocket endpoint protected by token."""
    # Verify token before accepting connection
    username = verify_token(token)
    if username is None:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION, reason="Invalid token")
        return

    await manager.connect(websocket)
    try:
        # Send message history to the connected user
        history = await get_recent_messages(50)
        for message in history:
            await websocket.send_text(json.dumps(message))

        # Main message loop
        while True:
            data = await websocket.receive_text()
            payload = parse_payload(data)
            # Force sender to be the authenticated user for security
            payload["sender"] = username
            await save_message(payload["sender"], payload["content"])
            await manager.broadcast(json.dumps(payload))
    except WebSocketDisconnect:
        await manager.disconnect(websocket)
    except Exception:
        await manager.disconnect(websocket)



if __name__ == "__main__":
    import uvicorn

    uvicorn.run("main:app", host="0.0.0.0", port=8000, log_level="info")
