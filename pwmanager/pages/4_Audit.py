import streamlit as st
from collections import Counter
from datetime import datetime, timedelta
from app import get_services, require_auth
from services.strength_service import analyze_password, get_strength_label, get_strength_color
from services.breach_service import check_password_breach


def main():
    require_auth()
    services = get_services()
    vault = services["vault"]

    user = st.session_state.user
    key = st.session_state.key

    st.title("🛡️ Security Audit")

    entries = vault.list_entries(user.id, key)
    if not entries:
        st.info("No entries to audit. Add some credentials first.")
        return

    passwords = []
    sites = []
    for _, data in entries:
        passwords.append(data.password)
        sites.append(data.site)

    strength_results = [analyze_password(p) for p in passwords]
    scores = [r["score"] for r in strength_results]

    weak_count = sum(1 for s in scores if s <= 1)
    fair_count = sum(1 for s in scores if s == 2)
    good_count = sum(1 for s in scores if s >= 3)

    reused = Counter(passwords)
    reused_count = sum(1 for c in reused.values() if c > 1)

    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Total Entries", len(entries))
    col2.metric("Weak (0-1)", weak_count, delta_color="inverse")
    col3.metric("Reused", reused_count, delta_color="inverse")
    col4.metric("Good+ (3-4)", good_count)

    st.divider()

    tab1, tab2, tab3, tab4 = st.tabs(["Weak Passwords", "Reused Passwords", "Breach Check", "All Entries"])

    with tab1:
        st.subheader("Weak & Fair Passwords")
        weak_entries = [(e, d, r) for (e, d), r in zip(entries, strength_results) if r["score"] <= 2]
        if not weak_entries:
            st.success("No weak passwords found!")
        else:
            for entry, data, result in weak_entries:
                with st.expander(f"⚠️ {data.site} — {data.username}  (Score: {result['score']}/4)"):
                    st.write(f"**Strength:** {get_strength_label(result['score'])}")
                    st.progress(result["score"] / 4)
                    st.write(f"Crack time: {result['crack_time_display']}")
                    if result["feedback"]:
                        st.warning(result["feedback"])
                    for s in result["suggestions"]:
                        st.caption(f"💡 {s}")

    with tab2:
        st.subheader("Reused Passwords")
        pw_to_entries = {}
        for entry, data in entries:
            pw_to_entries.setdefault(data.password, []).append((entry, data))

        reused_groups = {pw: lst for pw, lst in pw_to_entries.items() if len(lst) > 1}
        if not reused_groups:
            st.success("No reused passwords!")
        else:
            for pw, lst in reused_groups.items():
                with st.expander(f"🔁 Used {len(lst)} times"):
                    for entry, data in lst:
                        st.write(f"- {data.site} — {data.username}")

    with tab3:
        st.subheader("Breach Check (HaveIBeenPwned)")
        st.caption("Only first 5 chars of SHA-1 sent to API (k-anonymity)")
        if st.button("🔍 Check All Passwords", type="primary"):
            with st.spinner("Checking..."):
                breach_results = {}
                for pw in set(passwords):
                    count = check_password_breach(pw)
                    if count > 0:
                        breach_results[pw] = count

            if not breach_results:
                st.success("No breached passwords found!")
            else:
                st.error(f"Found {len(breach_results)} breached password(s)!")
                for pw, count in breach_results.items():
                    for entry, data in entries:
                        if data.password == pw:
                            st.error(f"🚨 **{data.site}** — {data.username} — Found in {count} breach(es)")

    with tab4:
        st.subheader("All Entries Overview")
        for entry, data in entries:
            result = analyze_password(data.password)
            color = get_strength_color(result["score"])
            with st.expander(f"{data.site} — {data.username}  [{get_strength_label(result['score'])}]"):
                st.markdown(f"**Strength:** <span style='color:{color}'>{get_strength_label(result['score'])}</span>", unsafe_allow_html=True)
                st.progress(result["score"] / 4)


if __name__ == "__main__":
    main()