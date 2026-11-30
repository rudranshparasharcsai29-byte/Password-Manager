import streamlit as st
from db.mockdb import MockDB
from services.auth_service import AuthService
from services.vault_service import VaultService
from services.audit_service import AuditService
from core.security import AutoLock


st.set_page_config(
    page_title="Password Manager",
    page_icon="🔐",
    layout="wide",
    initial_sidebar_state="expanded",
)


@st.cache_resource
def get_db():
    return MockDB()


@st.cache_resource
def get_services():
    db = get_db()
    return {
        "auth": AuthService(db),
        "vault": VaultService(db),
        "audit": AuditService(db),
    }


def init_session():
    if "user" not in st.session_state:
        st.session_state.user = None
    if "key" not in st.session_state:
        st.session_state.key = None
    if "autolock" not in st.session_state:
        st.session_state.autolock = AutoLock()


def check_autolock():
    if st.session_state.user and st.session_state.autolock.is_locked():
        logout()


def logout():
    st.session_state.user = None
    st.session_state.key = None
    st.session_state.autolock = AutoLock()
    st.rerun()


def require_auth():
    check_autolock()
    if not st.session_state.user:
        st.switch_page("pages/1_Login.py")


def update_activity():
    if st.session_state.user:
        st.session_state.autolock.update_activity()


def main():
    init_session()
    update_activity()

    st.sidebar.title("🔐 Password Manager")

    if st.session_state.user:
        st.sidebar.write(f"Logged in as: **{st.session_state.user.username}**")
        remaining = st.session_state.autolock.remaining_seconds()
        if remaining > 0:
            st.sidebar.write(f"Auto-lock in: {remaining}s")
        if st.sidebar.button("Logout", use_container_width=True):
            logout()

        pg = st.navigation([
            st.Page("pages/2_Vault.py", title="📦 Vault", icon="📦"),
            st.Page("pages/3_Generator.py", title="🔑 Generator", icon="🔑"),
            st.Page("pages/4_Audit.py", title="🛡️ Security Audit", icon="🛡️"),
            st.Page("pages/5_Settings.py", title="⚙️ Settings", icon="⚙️"),
            st.Page("pages/6_TOTP.py", title="🔐 2FA Codes", icon="🔐"),
            st.Page("pages/7_Activity.py", title="📋 Activity Log", icon="📋"),
        ])
    else:
        pg = st.navigation([
            st.Page("pages/1_Login.py", title="🔐 Login / Register", icon="🔐"),
        ])

    pg.run()


if __name__ == "__main__":
    main()