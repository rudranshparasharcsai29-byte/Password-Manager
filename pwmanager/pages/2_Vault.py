import streamlit as st
import pyperclip
from app import get_services, require_auth
from models.schemas import EntryData


def main():
    require_auth()
    services = get_services()
    vault = services["vault"]
    audit = services["audit"]

    user = st.session_state.user
    key = st.session_state.key

    st.title("📦 Vault")

    with st.sidebar:
        st.header("Filters")
        search = st.text_input("🔍 Search", placeholder="site or username...")
        all_tags = set()
        entries_data = vault.list_entries(user.id, key)
        for _, data in entries_data:
            all_tags.update(data.tags)
        selected_tags = st.multiselect("🏷️ Tags", sorted(all_tags))
        st.divider()
        if st.button("➕ Add Entry", use_container_width=True, type="primary"):
            st.session_state.edit_entry = None
            st.session_state.show_form = True
            st.rerun()

    filtered = vault.search_entries(user.id, key, search, selected_tags)

    if not filtered:
        st.info("No entries found. Click 'Add Entry' to create one.")
        return

    for entry, data in filtered:
        with st.expander(f"🌐 {data.site}  |  👤 {data.username}", expanded=False):
            col1, col2 = st.columns([3, 1])

            with col1:
                st.write(f"**Password:** {'•' * len(data.password)}")
                if st.button("👁️ Show", key=f"show_{entry.id}"):
                    st.session_state[f"show_pw_{entry.id}"] = not st.session_state.get(f"show_pw_{entry.id}", False)
                if st.session_state.get(f"show_pw_{entry.id}", False):
                    st.code(data.password, language=None)
                    if st.button("📋 Copy", key=f"copy_{entry.id}"):
                        pyperclip.copy(data.password)
                        st.toast("Copied! Clears in 30s", icon="📋")

                if data.notes:
                    st.write(f"**Notes:** {data.notes}")
                if data.tags:
                    st.write("**Tags:** " + " ".join(f"`{t}`" for t in data.tags))
                if data.totp_secret:
                    from services.totp_service import get_totp_code
                    code = get_totp_code(data.totp_secret)
                    st.write(f"**2FA Code:** `{code}`")

            with col2:
                if st.button("✏️ Edit", key=f"edit_{entry.id}", use_container_width=True):
                    st.session_state.edit_entry = entry.id
                    st.session_state.edit_data = data
                    st.session_state.show_form = True
                    st.rerun()
                if st.button("🗑️ Delete", key=f"del_{entry.id}", use_container_width=True, type="secondary"):
                    if st.session_state.get(f"confirm_del_{entry.id}", False):
                        vault.delete_entry(user.id, entry.id)
                        audit.log_event(user.id, f"delete_entry:{data.site}")
                        st.success("Deleted")
                        st.rerun()
                    else:
                        st.session_state[f"confirm_del_{entry.id}"] = True
                        st.warning("Click again to confirm")

    if st.session_state.get("show_form", False):
        show_entry_form(vault, audit, user, key)


def show_entry_form(vault, audit, user, key):
    st.divider()
    editing = st.session_state.get("edit_entry")
    data = st.session_state.get("edit_data", EntryData(site="", username="", password="", notes="", tags=[]))

    with st.form("entry_form"):
        st.subheader("✏️ Edit Entry" if editing else "➕ Add Entry")
        site = st.text_input("Site / URL", value=data.site)
        username = st.text_input("Username / Email", value=data.username)
        password = st.text_input("Password", value=data.password, type="password")
        notes = st.text_area("Notes", value=data.notes)
        tags_input = st.text_input("Tags (comma-separated)", value=", ".join(data.tags))
        totp_secret = st.text_input("TOTP Secret (optional)", value=data.totp_secret or "", help="Base32 secret for 2FA")

        col1, col2 = st.columns(2)
        with col1:
            save = st.form_submit_button("💾 Save", type="primary", use_container_width=True)
        with col2:
            cancel = st.form_submit_button("✖️ Cancel", use_container_width=True)

        if save:
            if not site or not username or not password:
                st.error("Site, username, and password are required")
            else:
                entry_data = EntryData(
                    site=site,
                    username=username,
                    password=password,
                    notes=notes,
                    tags=[t.strip() for t in tags_input.split(",") if t.strip()],
                    totp_secret=totp_secret or None,
                )
                if editing:
                    vault.update_entry(user.id, key, editing, entry_data)
                    audit.log_event(user.id, f"edit_entry:{site}")
                    st.success("Entry updated")
                else:
                    vault.add_entry(user.id, key, entry_data)
                    audit.log_event(user.id, f"add_entry:{site}")
                    st.success("Entry added")
                st.session_state.show_form = False
                st.session_state.edit_entry = None
                st.session_state.edit_data = None
                st.rerun()

        if cancel:
            st.session_state.show_form = False
            st.session_state.edit_entry = None
            st.session_state.edit_data = None
            st.rerun()


if __name__ == "__main__":
    main()