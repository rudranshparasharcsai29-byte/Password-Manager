import streamlit as st
from app import get_services, require_auth


def main():
    require_auth()
    services = get_services()
    audit = services["audit"]

    user = st.session_state.user

    st.title("📋 Activity Log")

    logs = audit.get_logs(user.id)

    if not logs:
        st.info("No activity logged yet.")
        return

    col1, col2 = st.columns([1, 4])
    with col1:
        if st.button("🔍 Verify Integrity", type="primary"):
            valid = audit.verify_integrity(user.id)
            if valid:
                st.success("✅ Audit log integrity verified — no tampering detected")
            else:
                st.error("❌ Audit log integrity check FAILED — possible tampering!")

    st.divider()

    for log in reversed(logs):
        with st.expander(f"{log.timestamp.strftime('%Y-%m-%d %H:%M:%S')} — {log.event}"):
            st.write(f"**Event:** {log.event}")
            st.write(f"**Time:** {log.timestamp.isoformat()}")
            st.write(f"**Hash:** `{log.hash.hex()}`")
            st.write(f"**Prev Hash:** `{log.prev_hash.hex()}`")


if __name__ == "__main__":
    main()