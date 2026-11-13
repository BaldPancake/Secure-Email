
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI(
    title="Secure Email System API",
    description="Backend API for the FYP secure email system",
    version="1.0.0"
)

# Allow the React development server to communicate with FastAPI
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.get("/")
def root():
    return {"message": "Secure Email System Backend"}

@app.get("/api/health")
def health_check():
    return {
        "status": "running",
        "system": "Secure Email System"
    }
