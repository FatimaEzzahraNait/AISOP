CUSTOM_CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@500;600;700&family=Inter:wght@400;500&display=swap');

html, body, [class*="css"] {
    font-family: 'Inter', sans-serif;
}
h1, h2, h3 {
    font-family: 'Space Grotesk', sans-serif !important;
}
h1 {
    color: #1E293B !important;
    border-left: 4px solid #2563EB;
    padding-left: 14px;
}
h2 {
    color: #1E293B !important;
    border-left: 4px solid #E2E8F0;
    padding-left: 12px;
    margin-top: 1.8em !important;
}
[data-testid="stMetric"] {
    background-color: #F8FAFC;
    border: 1px solid #E2E8F0;
    border-left: 3px solid #2563EB;
    border-radius: 8px;
    padding: 16px 18px;
}
[data-testid="stMetricLabel"] {
    color: #64748B !important;
}
[data-testid="stMetricValue"] {
    font-family: 'Space Grotesk', sans-serif !important;
    color: #1E293B !important;
}
.stDataFrame {
    border: 1px solid #E2E8F0;
    border-radius: 8px;
}
div[data-testid="stAlert"] {
    border-radius: 8px;
    border-left-width: 4px;
}
hr {
    border-color: #E2E8F0 !important;
}
.stButton > button {
    background-color: #2563EB;
    color: #FFFFFF;
    font-weight: 600;
    border-radius: 6px;
    border: none;
}
.stButton > button:hover {
    background-color: #1D4ED8;
    color: #FFFFFF;
}
[data-testid="stSidebar"] {
    background-color: #F8FAFC;
    border-right: 1px solid #E2E8F0;
}
[data-testid="stSidebar"] a {
    display: block;
    padding: 8px 12px;
    margin-bottom: 4px;
    border-radius: 6px;
    color: #1E293B !important;
    text-decoration: none !important;
    font-size: 0.92rem;
    transition: background-color 0.15s ease;
}
[data-testid="stSidebar"] a:hover {
    background-color: #EFF6FF;
    color: #2563EB !important;
}
.sidebar-title {
    font-family: 'Space Grotesk', sans-serif;
    font-size: 1.3rem;
    font-weight: 700;
    color: #2563EB;
    margin-bottom: 2px;
}
.sidebar-caption {
    color: #64748B;
    font-size: 0.8rem;
    margin-bottom: 18px;
}
.sidebar-group {
    color: #94A3B8;
    font-size: 0.72rem;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    margin: 14px 0 4px 12px;
}
</style>
"""
COLOR_GOOD = "#16A34A"
COLOR_MEDIUM = "#F97316"
COLOR_SUSPECT = "#2563EB"
