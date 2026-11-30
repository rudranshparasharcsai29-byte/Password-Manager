import streamlit as st
from app import get_services, require_auth


def main():
    if st.session_state.user:
        st.switch_page("app.py")

    services = get_services()
    auth = services["auth"]

    tab_login, tab_register = st.tabs(["Login", "Register"])

    with tab_login:
        with st.form("login_form"):
            username = st.text_input("Username")
            password = st.text_input("Master Password", type="password")
            submitted = st.form_submit_button("Unlock Vault", use_container_width=True, type="primary")

            if submitted:
                if not username or not password:
                    st.error("Please enter both username and master password")
                else:
                    try:
                        user, key = auth.login(username, password)
                        st.session_state.user = user
                        st.session_state.key = key
                        st.success("Vault unlocked!")
                        st.rerun()
                    except ValueError as e:
                        st.error(str(e))

    with tab_register:
        with st.form("register_form"):
            new_username = st.text_input("Username")
            new_password = st.text_input("Master Password", type="password", help="Use a strong, memorable password. This cannot be recovered.")
            confirm_password = st.text_input("Confirm Master Password", type="password")
            submitted = st.form_submit_button("Create Account", use_container_width=True, type="primary")

            if submitted:
                if not new_username or not new_password:
                    st.error("Please fill in all fields")
                elif new_password != confirm_password:
                    st.error("Passwords do not match")
                elif len(new_password) < 12:
                    st.error("Master password must be at least 12 characters")
                else:
                    try:
                        user = auth.register(new_username, new_password)
                        st.success(f"Account created for {user.username}!")
                        st.info("You can now login with your credentials.")
                    except ValueError as e:
                        st.error(str(e))

    st.markdown("---")
    st.caption("⚠️ Master password cannot be recovered. Store it securely.")


if __name__ == "__main__":
    main()