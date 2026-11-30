import streamlit as st
import time
from app import get_services, require_auth
from services.totp_service import get_totp_code, generate_totp_secret, get_totp_uri
from services.vault_service import VaultService


def main():
    require_auth()
    services = get_services()
    vault = services["vault"]
    audit = services["audit"]

    user = st.session_state.user
    key = st.session_state.key

    st.title("🔐 2FA Codes (TOTP)")

    entries = vault.list_entries(user.id, key)
    totp_entries = [(e, d) for e, d in entries if d.totp_secret]

    if not totp_entries:
        st.info("No TOTP secrets stored. Add one when creating/editing an entry.")
        with st.expander("➕ Add TOTP Secret"):
            with st.form("add_totp"):
                site = st.text_input("Site / Service")
                username = st.text_input("Username")
                secret = st.text_input("TOTP Secret (Base32)", help="Paste the secret from your authenticator app setup")
                if st.form_submit_button("Save", type="primary"):
                    if site and username and secret:
                        from models.schemas import EntryData
                        data = EntryData(site=site, username=username, password="", notes="", tags=["2fa"], totp_secret=secret)
                        vault.add_entry(user.id, key, data)
                        audit.log_event(user.id, f"add_totp:{site}")
                        st.success("Saved!")
                        st.rerun()
        return

    placeholder = st.empty()
    while True:
        with placeholder.container():
            for entry, data in totp_entries:
                code = get_totp_code(data.totp_secret)
                remaining = 30 - (int(time.time()) % 30)
                col1, col2, col3 = st.columns([3, 1, 1])
                with col1:
                    st.write(f"**{data.site}** — {data.username}")
                with col2:
                    st.code(code, language=None)
                with col3:
                    st.progress(remaining / 30)
                    st.caption(f"{remaining}s")
                st.divider()

        time.sleep(1)


if __name__ == "__main__":
    main()