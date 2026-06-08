from fastapi import FastAPI, UploadFile, File, Request, Depends
from fastapi.responses import JSONResponse, HTMLResponse
from fastapi.templating import Jinja2Templates
from fastapi.staticfiles import StaticFiles
from fastapi.responses import RedirectResponse

import pandas as pd
import os


# ── Auth ──────────────────────────────────────────────────────────────────────
from auth import init_db
from auth.routes import router as auth_router, get_current_user
from auth.models import User, SubscriptionType
from sqlalchemy.orm import Session
from auth.database import SessionLocal, get_db

from core.normalizer import normalize_dataframe

from core.timeline import (
    most_contacted,
    contact_timeline,
    hourly_activity,
    frequent_towers,
    direction_analysis,
    night_activity,
    silent_periods,

    residence_zone_analysis,
    silent_period_residence_analysis
)

from core.map_utils import generate_map_data

from core.comparison import (
    same_tower_same_time,
    common_contacts
)

from core.relationship import (
    direct_contacts,
    relationship_score_engine,
    relationship_intelligence
)

from core.network_graph import (
    build_network_data
)

from core.movement import (
    workplace_analysis,
    daily_route_analysis,
    route_frequency_analysis,
    movement_radius_analysis,
    unusual_travel_detection,
    unusual_days_only
)

from core.mhe import (
    meeting_hotspots,
    hotspot_dates
)

app = FastAPI()
app.mount("/static", StaticFiles(directory="static"), name="static")
templates = Jinja2Templates(directory="templates")

# ── Register auth routes and create DB tables ────────────────────────────────
app.include_router(auth_router, prefix="/auth")
init_db()

# ── Redirect to login when session is missing or expired ─────────────────────
from auth.routes import NotAuthenticatedException
from fastapi.responses import RedirectResponse as _RedirectResponse

@app.exception_handler(NotAuthenticatedException)
async def not_authenticated_handler(request, exc):
    return _RedirectResponse(url="/auth/login", status_code=303)


UPLOAD_DIR = "uploads"
os.makedirs(UPLOAD_DIR, exist_ok=True)


latest_dashboard_data = {}
latest_map_data = []
latest_residence_data = []
latest_comparison_data = {}
latest_network_data = {}

# -----------------------------------
# HOME
# -----------------------------------
@app.get("/", response_class=HTMLResponse)
def home(request: Request):
    return templates.TemplateResponse("landing.html", {"request": request})


@app.get("/upload", response_class=HTMLResponse)
def upload_page(request: Request, current_user: User = Depends(get_current_user)):
    return templates.TemplateResponse(
        "upload.html",
        {"request": request, "username": current_user.username,
        "subscription_type": current_user.subscription_type.value}
    )
# -----------------------------------
# MAP DATA
# -----------------------------------
@app.get("/map-data")
def get_map_data():
    print("MAP DATA TYPE:", type(latest_map_data))

    if len(latest_map_data) > 0:
        print("FIRST RECORD:")
        print(latest_map_data[0])

    return latest_map_data

# -----------------------------------
# RESIDENCE DATA
# -----------------------------------
@app.get("/residence-data")
def get_residence_data():
    return latest_residence_data

@app.get(
    "/dashboard",
    response_class=HTMLResponse
)
def dashboard(request: Request):
    return templates.TemplateResponse(
        "dashboard.html",
        {
            "request": request
        }
    )

@app.get("/dashboard-data")
def dashboard_data():
    return latest_dashboard_data

# -----------------------------------
# MAP PAGE
# -----------------------------------
@app.get("/map", response_class=HTMLResponse)
def map_page(request: Request):
    return templates.TemplateResponse(
        "map.html",
        {
            "request": request
        }
    )


# -----------------------------------
# RESIDENCE MAP
# -----------------------------------
@app.get("/residence-map", response_class=HTMLResponse)
def residence_map(request: Request):
    return templates.TemplateResponse(
        "residence_map.html",
        {
            "request": request
        }
    )


# -----------------------------------
# READ FILE
# -----------------------------------
def read_uploaded_file(path, filename):
    extension = filename.split(".")[-1].lower()

    if extension == "csv":
        return pd.read_csv(
            path,
            dtype=str
        )
    elif extension == "xlsx":
        return pd.read_excel(
            path,
            dtype=str
        )
    elif extension == "xls":
        return pd.read_excel(
            path,
            engine="xlrd",
            dtype=str
        )
    else:
        raise Exception(
            "Only CSV/XLS/XLSX supported"
        )


# -----------------------------------
# SINGLE CDR ANALYSIS
# -----------------------------------
@app.post("/upload-cdr/")
async def upload_cdr(
    file: UploadFile = File(...),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    try:
        # --- Plan & limit check -------------------------------------------------
        if current_user.subscription_type == SubscriptionType.ONE_MONTH:
            remaining = current_user.uploads_remaining
            if remaining == 0:
                return JSONResponse(
                    status_code=403,
                    content={
                        "status": "error",
                        "message": "Upload limit reached (30 files). Upgrade your plan."
                    }
                )

        # --- File handling ------------------------------------------------------
        if not file.filename:
            return JSONResponse(
                status_code=400,
                content={
                    "status": "error",
                    "message": "Filename missing"
                }
            )

        file_path = os.path.join(
            UPLOAD_DIR,
            str(file.filename)
        )

        with open(file_path, "wb") as f:
            f.write(await file.read())

        try:
            df = read_uploaded_file(
                file_path,
                file.filename
            )
        finally:
            if os.path.exists(file_path):
                os.remove(file_path)

        # --- Normalise and analyse ----------------------------------------------
        normalized_df = normalize_dataframe(df)

        most_contacts = most_contacted(normalized_df)
        hourly = hourly_activity(normalized_df)
        silent_stats = silent_periods(normalized_df)

        global latest_map_data
        latest_map_data = generate_map_data(normalized_df)
        print("MAP RECORDS:", len(latest_map_data))
        if len(latest_map_data) > 0:
            print("FIRST RECORD:")
            print(latest_map_data[0])

        global latest_network_data
        latest_network_data = build_network_data(normalized_df)

        global latest_residence_data
        latest_residence_data = silent_period_residence_analysis(normalized_df)
        print("\nRESIDENCE DATA:")
        print(latest_residence_data[:3])

        relationship_scores = relationship_intelligence(normalized_df)

        workplace_data = workplace_analysis(normalized_df)

        daily_routes = daily_route_analysis(normalized_df)

        route_frequencies = route_frequency_analysis(normalized_df)

        movement_radius = movement_radius_analysis(normalized_df)

        utd = unusual_travel_detection(normalized_df)

        utd_summary = unusual_days_only(normalized_df)

        global latest_dashboard_data
        latest_dashboard_data = {
            "summary": {
                "records": len(normalized_df),
                "contacts": normalized_df["contact_number"].nunique(),
                "towers": normalized_df["tower_address"].nunique()
            },
            "top_contacts": relationship_scores,
            "hourly": hourly_activity(normalized_df),
            "residence": latest_residence_data,
            "workplace": workplace_data,
            "silent_periods": silent_stats,
            "route_frequency": route_frequencies,
            "movement_radius": movement_radius,
            "relationship": relationship_scores
        }

        # --- Increment upload counter for Basic users --------------------------
        if current_user.subscription_type == SubscriptionType.ONE_MONTH:
            current_user.uploads_used += 1
            db.add(current_user)
            db.commit()
            
        return RedirectResponse(
            url="/dashboard",
            status_code=303
        )

    except Exception as e:
        return JSONResponse(
            status_code=500,
            content={
                "status": "error",
                "message": str(e)
            }
        )


# -----------------------------------
# COMPARE TWO CDRS
# -----------------------------------
@app.post("/compare-cdrs/")
async def compare_cdrs(
    file1: UploadFile = File(...),
    file2: UploadFile = File(...),
    current_user: User = Depends(get_current_user)
):
    # --- Basic users cannot use dual analysis ----------------------------------
    if current_user.subscription_type == SubscriptionType.ONE_MONTH:
        return JSONResponse(
            status_code=403,
            content={
                "status": "error",
                "message": "Dual CDR analysis is not available for Basic plan. Upgrade to Standard or Extended."
            }
        )

    try:
        if not file1.filename:
            return {
                "status": "error",
                "message": "File1 missing filename"
            }

        if not file2.filename:
            return {
                "status": "error",
                "message": "File2 missing filename"
            }

        path1 = os.path.join(
            UPLOAD_DIR,
            str(file1.filename)
        )

        path2 = os.path.join(
            UPLOAD_DIR,
            str(file2.filename)
        )

        with open(path1, "wb") as f:
            f.write(await file1.read())

        with open(path2, "wb") as f:
            f.write(await file2.read())

        try:
            df1 = read_uploaded_file(path1, file1.filename)
        finally:
            if os.path.exists(path1):
                os.remove(path1)

        try:
            df2 = read_uploaded_file(path2, file2.filename)
        finally:
            if os.path.exists(path2):
                os.remove(path2)

        norm1 = normalize_dataframe(df1)
        norm2 = normalize_dataframe(df2)

        direct_relation = direct_contacts(norm1, norm2)
        meetings = same_tower_same_time(norm1, norm2)

        hotspots = meeting_hotspots(meetings)
        hotspot_history = hotspot_dates(meetings)

        common_contact_list = common_contacts(norm1, norm2)

        relationship_analysis = relationship_score_engine(
            norm1,
            norm2,
            direct_relation,
            common_contact_list,
            meetings
        )

        global latest_comparison_data
        latest_comparison_data = {
            "status": "success",
            "cdr_1_records": int(len(norm1)),
            "cdr_2_records": int(len(norm2)),
            "possible_meetings": meetings,
            "common_contacts": common_contact_list,
            "direct_relationship": direct_relation,
            "relationship_analysis": relationship_analysis,
            "meeting_hotspots": hotspots,
            "hotspot_history": hotspot_history
        }

        return RedirectResponse(url="/comparison-dashboard", status_code=303)

    except Exception as e:
        return {
            "status": "error",
            "message": str(e)
        }

@app.get("/compare-dashboard-data")
def compare_dashboard_data():
    return latest_comparison_data

@app.get("/comparison-dashboard", response_class=HTMLResponse)
def comparison_dashboard(request: Request):
    return templates.TemplateResponse(
        "comparison_dashboard.html",
        {"request": request}
    )

@app.get("/network-data")
def network_data():
    return latest_network_data

@app.get(
    "/network",
    response_class=HTMLResponse
)
def network_page(
    request: Request
):
    return templates.TemplateResponse(
        "network.html",
        {
            "request": request
        }
    )