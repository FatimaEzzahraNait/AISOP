import streamlit as st
import requests
import pandas as pd
from theme import CUSTOM_CSS, COLOR_GOOD, COLOR_MEDIUM, COLOR_SUSPECT

API_URL = "http://127.0.0.1:8000"

st.set_page_config(page_title="AISOP Dashboard", layout="wide")
st.markdown(CUSTOM_CSS, unsafe_allow_html=True)

with st.sidebar:
    st.markdown("### AISOP")
    st.markdown("""
    - [Vue d'ensemble](#aisop-ai-security-operations-platform)
    - [Alertes recentes](#alertes-recentes)
    - [Alertes Wazuh](#alertes-wazuh-environnement-de-laboratoire-reel)
    - [Threat Intelligence](#verification-de-reputation-ip-threat-intelligence)
    - [Explicabilite SHAP](#explicabilite-du-modele-shap)
    - [Traitement d'alerte](#traitement-d-une-alerte)
    - [Evolution temporelle](#evolution-temporelle-des-alertes)
    - [MITRE ATT&CK](#repartition-par-technique-mitre-att-ck)
    - [Top IP sources](#top-des-ip-sources-les-plus-actives)
    - [Detail par IP](#detail-des-alertes-par-ip)
    """)

st.title("AISOP — AI Security Operations Platform")
st.caption("Tableau de bord de supervision des détections d'anomalies réseau")

stats = requests.get(f"{API_URL}/stats").json()

col1, col2, col3 = st.columns(3)
col1.metric("Logs analysés", f"{stats['total_logs']:,}")
col2.metric("Prédictions générées", f"{stats['total_predictions']:,}")
col3.metric("Alertes détectées", f"{stats['total_alertes']:,}")

st.divider()

st.subheader("Répartition des alertes par type d'attaque")

df_types = pd.DataFrame(
    list(stats["alertes_par_type"].items()),
    columns=["Type", "Nombre"]
).sort_values("Nombre", ascending=False)

st.bar_chart(df_types.set_index("Type"))

st.divider()

st.subheader("Alertes récentes")

statut_filtre = st.selectbox("Filtrer par statut", ["Toutes", "nouvelle", "traitée", "ignorée"])

params = {}
if statut_filtre != "Toutes":
    params["statut"] = statut_filtre

alertes = requests.get(f"{API_URL}/alertes", params=params).json()

if alertes:
    df_alertes = pd.DataFrame(alertes)
    st.dataframe(df_alertes, use_container_width=True)
else:
    st.info("Aucune alerte trouvée pour ce filtre.")

st.divider()
st.header("Alertes Wazuh (environnement de laboratoire réel)")

min_level_filtre = st.slider("Niveau de sévérité minimum", 0, 15, 0)

wazuh_alertes = requests.get(
    f"{API_URL}/wazuh-alertes",
    params={"limit": 100, "min_level": min_level_filtre}
).json()

if wazuh_alertes:
    df_wazuh = pd.DataFrame(wazuh_alertes)
    df_wazuh_display = df_wazuh[["timestamp", "rule_level", "rule_description", "src_ip", "mitre_technique"]]

    def couleur_severite(row):
        niveau = row["rule_level"]
        if niveau >= 12:
            couleur = COLOR_SUSPECT
        elif niveau >= 8:
            couleur = COLOR_MEDIUM
        else:
            couleur = COLOR_GOOD
        return [f"border-left: 4px solid {couleur}" for _ in row]

    st.dataframe(
        df_wazuh_display.style.apply(couleur_severite, axis=1),
        use_container_width=True
    )

    st.subheader("Répartition par niveau de sévérité")
    level_counts = df_wazuh["rule_level"].value_counts().sort_index()
    st.bar_chart(level_counts, color=COLOR_MEDIUM)
else:
    st.info("Aucune alerte Wazuh trouvée pour ce filtre.")

st.divider()
st.header("Verification de reputation IP (Threat Intelligence)")

ip_a_verifier = st.text_input("Entrer une IP a verifier", value="50.16.16.211", key="ip_threat_intel")

if st.button("Verifier la reputation"):
    result = requests.get(f"{API_URL}/threat-intel/{ip_a_verifier}").json()
    if result["is_malicious"]:
        st.markdown(
            f'''<div style="background-color:#EFF6FF; border-left:4px solid {COLOR_SUSPECT}; border-radius:8px; padding:14px 18px; margin-bottom:8px;">
            <b style="color:{COLOR_SUSPECT};">IP suspecte detectee</b></div>''',
            unsafe_allow_html=True
        )
        if result.get("malware"):
            st.write(f"**abuse.ch** : {result['malware']} (statut : {result['c2_status']})")
        if result.get("otx_pulse_count"):
            st.write(f"**OTX** : {result['otx_pulse_count']} rapports de menace associes")
    else:
        st.markdown(
            f'''<div style="background-color:#F0FDF4; border-left:4px solid {COLOR_GOOD}; border-radius:8px; padding:14px 18px; margin-bottom:8px;">
            <b style="color:{COLOR_GOOD};">Aucune menace connue pour cette IP</b></div>''',
            unsafe_allow_html=True
        )
        if result.get("otx_pulse_count") is not None:
            st.caption(f"OTX : {result['otx_pulse_count']} rapports (aucun signalement)")

st.divider()
st.header("Explicabilite du modele (SHAP)")
st.caption("Importance des features dans les decisions du modele XGBoost, calculee sur un echantillon de test")

shap_data = requests.get(f"{API_URL}/shap-importance").json()
df_shap = pd.DataFrame(shap_data).head(10)

st.bar_chart(df_shap.set_index("feature"))

st.divider()
st.header("Traitement d'une alerte")

alerte_id_input = st.number_input("ID de l'alerte a traiter", min_value=1, step=1, key="alerte_id_traitement")
nouveau_statut = st.selectbox("Nouveau statut", ["traitee", "ignoree", "nouvelle"], key="nouveau_statut_select")

if st.button("Mettre a jour le statut"):
    response = requests.put(
        f"{API_URL}/alertes/{alerte_id_input}/statut",
        params={"statut": nouveau_statut}
    ).json()
    if "error" in response:
        st.error(response["error"])
    else:
        st.success(f"Alerte {alerte_id_input} mise a jour : {nouveau_statut}")

st.divider()
st.header("Evolution temporelle des alertes")

timeline_data = requests.get(f"{API_URL}/alertes/timeline").json()
if timeline_data:
    df_timeline = pd.DataFrame(timeline_data)
    df_timeline["heure"] = pd.to_datetime(df_timeline["heure"])
    st.line_chart(df_timeline.set_index("heure"))
else:
    st.info("Pas assez de donnees pour afficher la timeline.")

st.divider()
st.header("Repartition par technique MITRE ATT&CK")

mitre_data = requests.get(f"{API_URL}/mitre-breakdown").json()
if mitre_data:
    df_mitre = pd.DataFrame(mitre_data)
    st.bar_chart(df_mitre.set_index("technique"), color=COLOR_SUSPECT)
else:
    st.info("Aucune donnee MITRE ATT&CK disponible.")

st.divider()
st.header("Top des IP sources les plus actives")

top_ips_data = requests.get(f"{API_URL}/top-src-ips?limit=10").json()

if top_ips_data:
    for entry in top_ips_data:
        ip = entry["src_ip"]
        total = entry["total"]
        ti_result = requests.get(f"{API_URL}/threat-intel/{ip}").json()
        risk_result = requests.get(f"{API_URL}/risk-score/{ip}").json()

        col1, col2, col3, col4 = st.columns([2, 1, 1.5, 2])
        with col1:
            st.write(f"**{ip}**")
        with col2:
            st.write(f"{total} alertes")
        with col3:
            niveau = risk_result["niveau_risque"]
            score = risk_result["score"]
            if niveau == "Critique":
                couleur_risk = COLOR_SUSPECT
            elif niveau in ("Eleve", "Modere"):
                couleur_risk = COLOR_MEDIUM
            else:
                couleur_risk = COLOR_GOOD
            st.markdown(f'<span style="color:{couleur_risk}; font-weight:700;">{niveau} ({score}/100)</span>', unsafe_allow_html=True)
        with col4:
            if ti_result["is_malicious"]:
                st.markdown(f'<span style="color:{COLOR_SUSPECT}; font-weight:600;">⬤ Suspecte ({ti_result.get("malware", "?")})</span>', unsafe_allow_html=True)
            else:
                st.markdown(f'<span style="color:{COLOR_GOOD}; font-weight:600;">⬤ Aucune menace connue</span>', unsafe_allow_html=True)
else:
    st.info("Aucune IP source disponible.")

st.divider()
st.subheader("Detail des alertes par IP")

if top_ips_data:
    ip_options = [entry["src_ip"] for entry in top_ips_data]
    ip_selectionnee = st.selectbox("Choisir une IP a examiner", ip_options, key="ip_details_select")

    details = requests.get(f"{API_URL}/ip-details/{ip_selectionnee}").json()
    if details:
        df_details = pd.DataFrame(details)
        df_details = df_details.rename(columns={
            "rule_id": "Regle",
            "rule_description": "Description",
            "rule_level": "Niveau",
            "total": "Occurrences",
            "derniere_occurrence": "Derniere fois"
        })
        st.dataframe(df_details, use_container_width=True)
    else:
        st.info("Aucun detail disponible pour cette IP.")
