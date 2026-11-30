import streamlit as st
import secrets
import string
import pyperclip
from app import get_services, require_auth
from services.strength_service import analyze_password, get_strength_label, get_strength_color


def generate_random(length: int, use_upper: bool, use_lower: bool, use_digits: bool, use_symbols: bool) -> str:
    chars = ""
    if use_upper:
        chars += string.ascii_uppercase
    if use_lower:
        chars += string.ascii_lowercase
    if use_digits:
        chars += string.digits
    if use_symbols:
        chars += "!@#$%^&*()_+-=[]{}|;:,.<>?"
    if not chars:
        return ""
    return "".join(secrets.choice(chars) for _ in range(length))


def generate_passphrase(word_count: int, separator: str, capitalize: bool, include_number: bool) -> str:
    words = [
        "correct", "horse", "battery", "staple", "apple", "banana", "cherry", "diamond",
        "elephant", "forest", "guitar", "harbor", "island", "jungle", "kitchen", "laptop",
        "mountain", "night", "ocean", "piano", "quantum", "river", "sunset", "tiger",
        "umbrella", "valley", "window", "xenon", "yellow", "zebra"
    ]
    selected = [secrets.choice(words) for _ in range(word_count)]
    if capitalize:
        selected = [w.capitalize() for w in selected]
    result = separator.join(selected)
    if include_number:
        result += str(secrets.randbelow(10000)).zfill(4)
    return result


def main():
    require_auth()
    st.title("🔑 Password Generator")

    tab1, tab2 = st.tabs(["Random", "Passphrase"])

    with tab1:
        col1, col2 = st.columns([1, 1])
        with col1:
            length = st.slider("Length", 8, 64, 16)
            use_upper = st.checkbox("Uppercase (A-Z)", True)
            use_lower = st.checkbox("Lowercase (a-z)", True)
            use_digits = st.checkbox("Digits (0-9)", True)
            use_symbols = st.checkbox("Symbols (!@#...)", True)

        with col2:
            if st.button("🎲 Generate", type="primary", use_container_width=True):
                pw = generate_random(length, use_upper, use_lower, use_digits, use_symbols)
                st.session_state.generated_pw = pw

            if "generated_pw" in st.session_state:
                pw = st.session_state.generated_pw
                st.code(pw, language=None)
                col_a, col_b = st.columns(2)
                with col_a:
                    if st.button("📋 Copy", use_container_width=True):
                        pyperclip.copy(pw)
                        st.toast("Copied! Clears in 30s", icon="📋")
                with col_b:
                    analysis = analyze_password(pw)
                    st.metric("Strength", get_strength_label(analysis["score"]))
                    st.progress(analysis["score"] / 4)
                    if analysis["feedback"]:
                        st.caption(f"⚠️ {analysis['feedback']}")

    with tab2:
        col1, col2 = st.columns([1, 1])
        with col1:
            word_count = st.slider("Words", 3, 8, 4)
            separator = st.selectbox("Separator", ["-", "_", ".", " ", ""], index=0)
            capitalize = st.checkbox("Capitalize words", False)
            include_number = st.checkbox("Add number suffix", True)

        with col2:
            if st.button("🎲 Generate", type="primary", use_container_width=True, key="gen_phrase"):
                pw = generate_passphrase(word_count, separator, capitalize, include_number)
                st.session_state.generated_phrase = pw

            if "generated_phrase" in st.session_state:
                pw = st.session_state.generated_phrase
                st.code(pw, language=None)
                col_a, col_b = st.columns(2)
                with col_a:
                    if st.button("📋 Copy", use_container_width=True, key="copy_phrase"):
                        pyperclip.copy(pw)
                        st.toast("Copied! Clears in 30s", icon="📋")
                with col_b:
                    analysis = analyze_password(pw)
                    st.metric("Strength", get_strength_label(analysis["score"]))
                    st.progress(analysis["score"] / 4)
                    if analysis["feedback"]:
                        st.caption(f"⚠️ {analysis['feedback']}")

    st.divider()
    st.subheader("🔍 Check Any Password")
    check_pw = st.text_input("Enter password to analyze", type="password")
    if check_pw:
        analysis = analyze_password(check_pw)
        st.metric("Strength", get_strength_label(analysis["score"]))
        st.progress(analysis["score"] / 4)
        st.write(f"Estimated crack time: {analysis['crack_time_display']}")
        if analysis["feedback"]:
            st.warning(analysis["feedback"])
        if analysis["suggestions"]:
            for s in analysis["suggestions"]:
                st.caption(f"💡 {s}")


if __name__ == "__main__":
    main()