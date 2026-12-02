import json
import random
import streamlit as st
import crypto_utils as cu

st.set_page_config(
    page_title="Cryptographic Web Application",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ Streamlit + PyCryptodome 통합 보안 웹 애플리케이션")
st.caption("보안프로그래밍 중간고사 대체 과제 | 모듈 분리형 아키텍처 (app.py + crypto_utils.py)")

tabs = st.tabs([
    "1. AES 대칭키",
    "2. SHA-512 & HMAC",
    "3. RSA 공개키",
    "4. [보너스] 전자서명",
    "5. [보너스] 하이브리드 메시지",
    "6. [보너스] Diffie-Hellman",
    "7. [보너스] 파일 암복호화"
])

# =========================================================
# TAB 1: AES 대칭키 암호화 (GCM / OFB + SHA-512)
# =========================================================
with tabs[0]:
    st.subheader("1. AES 대칭키 암복호화 (GCM / OFB + SHA-512)")
    mode = st.radio("AES 운영 모드 선택", ["AES-256-GCM (scrypt KDF)", "AES-256-OFB (SHA-512 검증 결합)"], horizontal=True)

    if mode == "AES-256-GCM (scrypt KDF)":
        c1, c2 = st.columns(2)
        with c1:
            st.markdown("##### 🔒 GCM 암호화")
            pwd = st.text_input("비밀번호", type="password", key="gcm_pwd_in")
            msg = st.text_area("평문 입력", value="보안프로그래밍 AES-GCM 실습 메시지", key="gcm_msg_in")
            if st.button("GCM 암호화 실행", type="primary"):
                if not pwd or not msg:
                    st.error("비밀번호와 평문을 모두 입력해 주세요.")
                else:
                    st.session_state["gcm_bundle"] = cu.aes_gcm_encrypt(pwd, msg)
                    st.success("AES-GCM 암호화 및 인증 태그 생성 완료")

            if "gcm_bundle" in st.session_state:
                st.json(st.session_state["gcm_bundle"])

        with c2:
            st.markdown("##### 🔓 GCM 복호화")
            pwd_dec = st.text_input("복호화 비밀번호", type="password", key="gcm_pwd_dec")
            bundle_raw = st.text_area(
                "암호화 번들 JSON (수정 시 무결성 오류 확인 가능)",
                value=json.dumps(st.session_state.get("gcm_bundle", {}), indent=2),
                height=150
            )
            if st.button("GCM 복호화 및 검증"):
                try:
                    target_bundle = json.loads(bundle_raw)
                    pt = cu.aes_gcm_decrypt(pwd_dec, target_bundle)
                    st.success(f"복호화 및 MAC 태그 검증 성공: {pt}")
                except (ValueError, KeyError):
                    st.error("인증 실패: 비밀번호가 틀렸거나 데이터/태그가 위변조되었습니다.")
                except Exception as e:
                    st.error(f"오류: {e}")

    else:
        c1, c2 = st.columns(2)
        with c1:
            st.markdown("##### 🔒 OFB 암호화 (SHA-512 해시 결합)")
            msg_ofb = st.text_area("평문 입력", value="AES-OFB 해시 무결성 결합 테스트", key="ofb_msg_in")
            if st.button("OFB 암호화 실행", type="primary"):
                if not msg_ofb:
                    st.error("평문을 입력해 주세요.")
                else:
                    st.session_state["ofb_data"] = cu.aes_ofb_sha512_encrypt(msg_ofb)
                    st.success("OFB 암호화 완료 (E[SHA-512 || Message])")

            if "ofb_data" in st.session_state:
                st.json(st.session_state["ofb_data"])

        with c2:
            st.markdown("##### 🔓 OFB 복호화")
            if "ofb_data" in st.session_state:
                k_in = st.text_input("AES Key (Base64)", value=st.session_state["ofb_data"]["key"])
                iv_in = st.text_input("IV (Base64)", value=st.session_state["ofb_data"]["iv"])
                ct_in = st.text_area("Ciphertext (Base64)", value=st.session_state["ofb_data"]["ciphertext"])
                if st.button("OFB 복호화 및 해시 대조"):
                    try:
                        is_valid, pt = cu.aes_ofb_sha512_decrypt(k_in, iv_in, ct_in)
                        if is_valid:
                            st.success(f"SHA-512 해시 일치 (무결성 통과): {pt}")
                        else:
                            st.error("무결성 오류: 해시가 일치하지 않습니다. 데이터가 변조되었습니다.")
                    except Exception as e:
                        st.error(f"복호화 실패: {e}")
            else:
                st.info("먼저 암호화를 수행해 주세요.")

# =========================================================
# TAB 2: SHA-512 해시 및 HMAC
# =========================================================
with tabs[1]:
    st.subheader("2. SHA-512 해시 및 HMAC (무결성 및 인증)")
    c1, c2 = st.columns(2)
    with c1:
        st.markdown("##### 1) 단순 SHA-512 해시")
        h_txt = st.text_area("해시 대상 원문", value="Security Programming Hash Test", key="hash_in")
        if h_txt:
            st.code(cu.calc_sha512(h_txt), language="text")

    with c2:
        st.markdown("##### 2) HMAC-SHA-256 메시지 인증 코드")
        hmac_key = st.text_input("HMAC 비밀키 (Secret Key)", value="Hanshin-Secret-Key", key="hmac_k")
        hmac_msg = st.text_area("HMAC 대상 메시지", value="인증이 필요한 송수신 전문 데이터입니다.", key="hmac_m")
        if hmac_key and hmac_msg:
            mac_tag = cu.generate_hmac(hmac_key, hmac_msg)
            st.code(mac_tag, language="text")

            st.markdown("---")
            test_tag = st.text_input("검증할 HMAC 값 입력 (변조 테스트 가능)", value=mac_tag)
            if st.button("HMAC 유효성 검증"):
                if cu.verify_hmac(hmac_key, hmac_msg, test_tag):
                    st.success("검증 성공: 송신자 신원 및 메시지 무결성이 증명되었습니다.")
                else:
                    st.error("검증 실패: 비밀키가 틀렸거나 메시지가 변조되었습니다.")

# =========================================================
# TAB 3: RSA 공개키 암호화 (PKCS#1 OAEP)
# =========================================================
with tabs[2]:
    st.subheader("3. RSA 비대칭키 암복호화 (PKCS#1 OAEP)")

    # [AI 활용] 일반 전역 변수 사용 시 버튼 클릭으로 스크립트가 재실행될 때 키 값이 None으로
    # 초기화되는 문제를 해결하기 위해, st.session_state 딕셔너리 기반 초기화 방어 코드를 AI가 추천하여 적용함.
    if "rsa_keys" not in st.session_state:
        st.session_state["rsa_keys"] = None

    if st.button("RSA-2048 키 쌍 생성", key="rsa_kg"):
        with st.spinner("RSA 키 생성 중..."):
            st.session_state["rsa_keys"] = cu.generate_rsa_keypair(2048)
        st.success("RSA-2048 키 쌍 생성 완료")

    if st.session_state["rsa_keys"]:
        c1, c2 = st.columns(2)
        with c1:
            with st.expander("공개키 (Public Key)", expanded=False):
                st.code(st.session_state["rsa_keys"]["public"], language="text")
            rsa_pt = st.text_area("평문 입력 (최대 214바이트)", value="Hanshin Security RSA-OAEP Test", key="rsa_pt_in")
            if st.button("RSA 암호화 실행", type="primary"):
                try:
                    st.session_state["rsa_ct"] = cu.rsa_encrypt_oaep(st.session_state["rsa_keys"]["public"], rsa_pt)
                    st.success("암호화 완료")
                except ValueError as ve:
                    st.error(str(ve))

        with c2:
            with st.expander("개인키 (Private Key)", expanded=False):
                st.code(st.session_state["rsa_keys"]["private"], language="text")
            in_ct = st.text_area("암호문 (Base64)", value=st.session_state.get("rsa_ct", ""))
            if st.button("RSA 복호화 실행"):
                try:
                    pt = cu.rsa_decrypt_oaep(st.session_state["rsa_keys"]["private"], in_ct)
                    st.success(f"복호화 성공: {pt}")
                except Exception:
                    st.error("복호화 실패: 올바르지 않은 키이거나 암호문이 손상되었습니다.")
    else:
        st.info("먼저 키 쌍 생성 버튼을 눌러주세요.")

# =========================================================
# TAB 4: [보너스] 전자서명 (RSA PKCS#1 v1.5 + SHA-512)
# =========================================================
with tabs[3]:
    st.subheader("4. [보너스] RSA 디지털 전자서명 (부인방지 및 인증)")
    # [AI 활용] 탭 3과 동일한 st.session_state 초기화 방어 패턴을 AI가 추천하여 적용함 (Rerun 시 키 유지).
    if "sig_keys" not in st.session_state:
        st.session_state["sig_keys"] = None

    if st.button("서명자(Alice) 키 쌍 생성", key="sig_kg"):
        st.session_state["sig_keys"] = cu.generate_rsa_keypair(2048)
        st.success("서명자 키 쌍 생성 완료")

    if st.session_state["sig_keys"]:
        c1, c2 = st.columns(2)
        with c1:
            st.markdown("##### ✍️ 전자서명 생성 (Alice)")
            contract = st.text_area("전자 서약서 내용", value="본인은 소프트웨어융합학부 보안 과제 코드를 성실히 작성했습니다.", key="sig_txt")
            if st.button("서명 생성", type="primary"):
                st.session_state["cur_sig"] = cu.rsa_sign_message(st.session_state["sig_keys"]["private"], contract)
                st.session_state["cur_doc"] = contract
                st.success("전자서명(256바이트) 생성 완료")

            if "cur_sig" in st.session_state:
                st.code(st.session_state["cur_sig"], language="text")

        with c2:
            st.markdown("##### 🔍 전자서명 검증 (Bob)")
            v_doc = st.text_area("검증할 문서 (수정 시 검증 실패)", value=st.session_state.get("cur_doc", ""))
            v_sig = st.text_area("대조할 전자서명 (Base64)", value=st.session_state.get("cur_sig", ""))
            if st.button("서명 검증 수행"):
                if cu.rsa_verify_signature(st.session_state["sig_keys"]["public"], v_doc, v_sig):
                    st.success("✅ 서명 검증 성공: 원본 작성자가 맞으며 위변조가 없습니다.")
                else:
                    st.error("❌ 서명 검증 실패: 문서의 내용이 위조되었거나 잘못된 서명입니다.")
    else:
        st.info("먼저 서명자 키를 생성해 주세요.")

# =========================================================
# TAB 5: [보너스] 하이브리드 보안 메시지
# =========================================================
with tabs[4]:
    st.subheader("5. [보너스] 전자서명 결합 하이브리드(전자봉투) 통신")
    # [AI 활용] 탭 3과 동일한 st.session_state 초기화 방어 패턴을 AI가 추천하여 적용함 (Rerun 시 키 유지).
    if "hybrid_keys" not in st.session_state:
        st.session_state["hybrid_keys"] = None

    if st.button("Alice & Bob 키 쌍 일괄 생성", key="hyb_kg"):
        with st.spinner("통신 양측 RSA 키 생성 중..."):
            a = cu.generate_rsa_keypair(2048)
            b = cu.generate_rsa_keypair(2048)
            st.session_state["hybrid_keys"] = {
                "a_pri": a["private"], "a_pub": a["public"],
                "b_pri": b["private"], "b_pub": b["public"]
            }
        st.success("통신 양측 키 준비 완료")

    if st.session_state["hybrid_keys"]:
        c1, c2 = st.columns(2)
        with c1:
            st.markdown("##### 📤 송신단 (Alice 패킷 생성)")
            h_in = st.text_area("보안 메시지", value="하이브리드 전자봉투 보안 전송 테스트", key="hyb_txt")
            if st.button("전자봉투 패키징 실행", type="primary"):
                k = st.session_state["hybrid_keys"]
                st.session_state["hyb_packet"] = cu.hybrid_encrypt_packet(k["a_pri"], k["b_pub"], h_in)
                st.success("하이브리드 봉투 생성 완료")

            if "hyb_packet" in st.session_state:
                st.code(st.session_state["hyb_packet"][:100] + "... [생략]", language="text")

        with c2:
            st.markdown("##### 📥 수신단 (Bob 복호화 및 서명 검증)")
            in_p = st.text_area("수신 패킷 (Base64)", value=st.session_state.get("hyb_packet", ""))
            if st.button("패킷 복호화 및 서명 검증"):
                try:
                    k = st.session_state["hybrid_keys"]
                    is_valid, pt = cu.hybrid_decrypt_packet(k["b_pri"], k["a_pub"], in_p)
                    if is_valid:
                        st.success("✅ 복호화 및 전자서명 검증 완료!")
                        st.info(f"복원된 최종 평문: {pt}")
                    else:
                        st.error("❌ 복호화되었으나 서명 검증에 실패했습니다.")
                except Exception as e:
                    st.error(f"패킷 해체 실패: {e}")
    else:
        st.info("먼저 상단의 키 일괄 생성 버튼을 클릭하세요.")

# =========================================================
# TAB 6: [보너스] Diffie-Hellman 키 교환
# =========================================================
with tabs[5]:
    st.subheader("6. [보너스] Diffie-Hellman 키 교환 시뮬레이션")
    c1, c2 = st.columns(2)
    with c1:
        st.markdown("##### 1) 공개 매개변수 설정 ($p, g$)")
        if st.button("공개 소수 $p$ 및 생성자 $g$ 추출"):
            primes = cu.get_primes_in_range(200, 300)
            p_val = random.choice(primes)
            gens = cu.find_generators(p_val)
            g_val = random.choice(gens)
            st.session_state["dh"] = {"p": p_val, "g": g_val}
            st.success(f"매개변수 추출: p={p_val}, g={g_val}")

        if "dh" in st.session_state:
            p = st.session_state["dh"]["p"]
            g = st.session_state["dh"]["g"]
            st.write(f"- **공개 소수 ($p$):** `{p}`")
            st.write(f"- **공개 생성자 ($g$):** `{g}`")

            a_sec = st.slider("Alice의 개인 비밀값 ($a$)", 2, p - 1, 35)
            b_sec = st.slider("Bob의 개인 비밀값 ($b$)", 2, p - 1, 22)

            A = cu.dh_generate_public_value(g, a_sec, p)
            B = cu.dh_generate_public_value(g, b_sec, p)

            # [AI 활용] f-string 문자열 내 \bmod 작성 시 백스페이스(\b)로 해석되어 수식이 깨지는
            # 현상을 해결하기 위해, 이중 역슬래시(\\bmod) 이스케이프 처리를 AI가 추천하여 적용함.
            st.write(f"- Alice 공개값 $A = g^a \\bmod p$: `{A}`")
            st.write(f"- Bob 공개값 $B = g^b \\bmod p$: `{B}`")

    with c2:
        st.markdown("##### 2) 공유 비밀키 도출 결과")
        if "dh" in st.session_state:
            p = st.session_state["dh"]["p"]
            s_alice = cu.dh_compute_shared_secret(B, a_sec, p)
            s_bob = cu.dh_compute_shared_secret(A, b_sec, p)

            st.metric("Alice가 도출한 비밀키 ($B^a \\bmod p$)", s_alice)
            st.metric("Bob이 도출한 비밀키 ($A^b \\bmod p$)", s_bob)

            if s_alice == s_bob:
                st.success(f"🎉 키 교환 성공! 양측이 공통 비밀키 `{s_alice}` 를 안전하게 공유했습니다.")
            else:
                st.error("비밀키 불일치")
        else:
            st.info("왼쪽에서 매개변수를 먼저 생성해 주세요.")

# =========================================================
# TAB 7: [보너스] 파일 암복호화
# =========================================================
with tabs[6]:
    st.subheader("7. [보너스] 임의 파일 암호화 및 JSON 패키징")
    c1, c2 = st.columns(2)
    with c1:
        st.markdown("##### 📂 파일 암호화 & JSON 다운로드")
        f_up = st.file_uploader("암호화할 파일 선택", type=None, key="f_up_in")
        f_pwd = st.text_input("파일 암호화 비밀번호", type="password", key="f_pwd_in")
        if st.button("파일 암호화 실행", type="primary"):
            if not f_up or not f_pwd:
                st.error("파일과 비밀번호를 모두 입력하세요.")
            else:
                json_str = cu.encrypt_file_to_json(f_up.getvalue(), f_up.name, f_pwd)
                st.success("파일 암호화 완료 (JSON 패키지 생성)")
                st.download_button(
                    label="암호화된 JSON 패키지 다운로드",
                    data=json_str.encode('utf-8'),
                    file_name=f"{f_up.name}.enc.json",
                    mime="application/json"
                )

    with c2:
        st.markdown("##### 🔓 암호화 JSON 복원")
        f_json = st.file_uploader("복호화할 .enc.json 파일 업로드", type=["json"], key="f_json_in")
        f_pwd_dec = st.text_input("복호화 비밀번호", type="password", key="f_pwd_dec_in")
        if st.button("파일 복호화 실행"):
            if not f_json or not f_pwd_dec:
                st.error("파일과 비밀번호를 모두 입력하세요.")
            else:
                try:
                    orig_name, dec_bytes = cu.decrypt_file_from_json(f_json.getvalue().decode('utf-8'), f_pwd_dec)
                    st.success(f"복호화 성공! 원본 파일: {orig_name}")
                    st.download_button(
                        label=f"복원된 파일 다운로드 ({orig_name})",
                        data=dec_bytes,
                        file_name=f"recovered_{orig_name}"
                    )
                except ValueError:
                    st.error("복호화 실패: 비밀번호가 틀렸거나 내용/태그가 위변조되었습니다.")
                except Exception as e:
                    st.error(f"오류: {e}")