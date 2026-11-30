import streamlit as st
import json
import base64
from datetime import datetime
from app import get_services, require_auth
from core.crypto import derive_key, encrypt_entry, decrypt_entry
from core.security import AutoLock


def main():
    require_auth()
    services = get_services()
    vault = services["vault"]
    audit = services["audit"]

    user = st.session_state.user
    key = st.session_state.key

    st.title("⚙️ Settings")

    tab1, tab2, tab3 = st.tabs(["Auto-Lock", "Export Backup", "Import Backup"])

    with tab1:
        st.subheader("Auto-Lock Timer")
        current = st.session_state.autolock.timeout_seconds // 60
        new_timeout = st.slider("Lock after (minutes)", 1, 60, current, help="Vault will auto-lock after this many minutes of inactivity")
        if st.button("Save", type="primary"):
            st.session_state.autolock.timeout_seconds = new_timeout * 60
            st.success(f"Auto-lock set to {new_timeout} minute(s)")

        st.divider()
        st.write(f"**Current status:** {'Locked' if st.session_state.autolock.is_locked() else 'Unlocked'}")
        st.write(f"**Time remaining:** {st.session_state.autolock.remaining_seconds()} seconds")

    with tab2:
        st.subheader("Export Encrypted Backup")
        st.caption("Exports all entries encrypted with your master password. Can be imported on another device.")

        if st.button("Generate Backup", type="primary"):
            entries = vault.list_entries(user.id, key)
            backup_data = {
                "version": 1,
                "exported_at": datetime.utcnow().isoformat(),
                "username": user.username,
                "entries": []
            }
            for entry, data in entries:
                backup_data["entries"].append({
                    "site": data.site,
                    "username": data.username,
                    "password": data.password,
                    "notes": data.notes,
                    "tags": data.tags,
                    "totp_secret": data.totp_secret,
                })

            json_str = json.dumps(backup_data, separators=(",", ":"))
            encrypted = encrypt_entry(key, user.id, 0, backup_data)
            b64 = base64.b64encode(encrypted).decode()

            st.code(b64, language=None)
            st.download_button(
                "📥 Download .bak",
                data=b64,
                file_name=f"pwmanager_backup_{datetime.utcnow().strftime('%Y%m%d')}.bak",
                mime="text/plain",
                use_container_width=True
            )
            st.success("Backup generated! Store it securely.")

    with tab3:
        st.subheader("Import Encrypted Backup")
        st.caption("Paste a backup string or upload a .bak file")

        uploaded = st.file_uploader("Upload .bak file", type=["bak", "txt"])
        pasted = st.text_area("Or paste backup string", height=100)

        if st.button("Import", type="primary"):
            backup_b64 = None
            if uploaded:
                backup_b64 = uploaded.read().decode().strip()
            elif pasted:
                backup_b64 = pasted.strip()

            if not backup_b64:
                st.error("No backup provided")
            else:
                try:
                    encrypted = base64.b64decode(backup_b64)
                    backup_data = decrypt_entry(key, user.id, 0, encrypted)

                    imported = 0
                    for item in backup_data.get("entries", []):
                        from models.schemas import EntryData
                        entry_data = EntryData(**item)
                        vault.add_entry(user.id, key, entry_data)
                        imported += 1

                    audit.log_event(user.id, f"import_backup:{imported}_entries")
                    st.success(f"Imported {imported} entries!")
                    st.rerun()
                except Exception as e:
                    st.error(f"Import failed: {e}. Wrong master password or corrupted backup?")


if __name__ == "__main__":
    main()