"""Deterministic synthetic dataset generators for transaction fraud and multilingual scam NLP training."""

from __future__ import annotations

import numpy as np

TRANSACTION_FEATURE_NAMES = [
    "amount_log",
    "is_round_high_amount",
    "is_collect_request",
    "is_qr_or_intent",
    "hour_of_day",
    "velocity_1h",
    "velocity_24h",
    "amount_vs_user_avg_ratio",
    "recipient_age_days",
    "recipient_report_count",
    "device_changed",
    "geo_anomaly",
    "payee_handle_risk",
    "behavioral_hesitation_score",
]


def generate_transaction_dataset(n_samples: int = 3600, seed: int = 42) -> tuple[np.ndarray, np.ndarray]:
    """Generate realistic synthetic UPI transactions with realistic class overlap (no trivial separability)."""
    rng = np.random.default_rng(seed)
    n_fraud = int(n_samples * 0.24)
    n_legit = n_samples - n_fraud

    # Legitimate transactions (including occasional high-value rent/tuition or new recipients)
    legit_amount = np.clip(rng.lognormal(mean=7.1, sigma=1.15, size=n_legit), 10.0, 95000.0)
    legit = np.column_stack([
        np.log1p(legit_amount),
        ((legit_amount >= 5000) & (np.round(legit_amount) % 1000 == 0)).astype(float),
        rng.binomial(1, 0.08, size=n_legit),
        rng.binomial(1, 0.35, size=n_legit),
        rng.choice(24, size=n_legit, p=[
            0.01, 0.01, 0.01, 0.01, 0.01, 0.02, 0.04, 0.05, 0.07, 0.08, 0.08, 0.07,
            0.07, 0.06, 0.06, 0.06, 0.06, 0.06, 0.06, 0.05, 0.03, 0.01, 0.01, 0.01,
        ]),
        rng.poisson(1.1, size=n_legit),
        rng.poisson(3.2, size=n_legit),
        np.clip(rng.lognormal(mean=0.0, sigma=0.55, size=n_legit), 0.1, 8.0),
        np.clip(rng.exponential(scale=260.0, size=n_legit), 1.0, 2000.0),
        rng.binomial(1, 0.02, size=n_legit) * rng.integers(1, 2, size=n_legit),
        rng.binomial(1, 0.05, size=n_legit),
        rng.binomial(1, 0.04, size=n_legit),
        np.clip(rng.beta(1.5, 8.0, size=n_legit), 0.0, 1.0),
        np.clip(rng.beta(1.4, 7.5, size=n_legit), 0.0, 1.0),
    ])

    # Fraudulent transactions (mix of collect scams, account takeover velocity, QR scams, small probe + drain)
    fraud_amount = np.where(
        rng.random(n_fraud) < 0.14,
        rng.uniform(1.0, 50.0, size=n_fraud),  # small verification probe scams
        np.clip(rng.lognormal(mean=8.85, sigma=0.95, size=n_fraud), 500.0, 100000.0),
    )
    fraud = np.column_stack([
        np.log1p(fraud_amount),
        ((fraud_amount >= 5000) & (rng.random(n_fraud) < 0.65)).astype(float),
        rng.binomial(1, 0.54, size=n_fraud),
        rng.binomial(1, 0.48, size=n_fraud),
        rng.choice(24, size=n_fraud, p=[
            0.07, 0.08, 0.08, 0.07, 0.06, 0.04, 0.03, 0.03, 0.03, 0.03, 0.04, 0.04,
            0.04, 0.04, 0.04, 0.04, 0.04, 0.04, 0.04, 0.03, 0.03, 0.02, 0.02, 0.02,
        ]),
        rng.poisson(4.2, size=n_fraud),
        rng.poisson(10.5, size=n_fraud),
        np.clip(rng.lognormal(mean=1.25, sigma=0.75, size=n_fraud), 0.2, 18.0),
        np.clip(rng.exponential(scale=18.0, size=n_fraud), 0.0, 400.0),
        rng.poisson(2.1, size=n_fraud),
        rng.binomial(1, 0.42, size=n_fraud),
        rng.binomial(1, 0.38, size=n_fraud),
        np.clip(rng.beta(4.8, 2.2, size=n_fraud), 0.0, 1.0),
        np.clip(rng.beta(4.5, 2.4, size=n_fraud), 0.0, 1.0),
    ])

    X = np.vstack([legit, fraud]).astype(np.float64)
    y = np.concatenate([np.zeros(n_legit, dtype=int), np.ones(n_fraud, dtype=int)])

    # Add realistic overlapping edge cases (e.g. legitimate travelers/new-device transfers & stealthy probes)
    n_hard = int(0.055 * len(y))
    hard_idx = rng.choice(len(y), size=n_hard, replace=False)
    for idx in hard_idx:
        if y[idx] == 0:
            # Legitimate user with unusual travel/new-device/high-amount burst
            X[idx, 5] += rng.integers(2, 5)
            X[idx, 7] *= rng.uniform(2.0, 4.5)
            X[idx, 10] = 1.0
            X[idx, 11] = float(rng.random() < 0.6)
            X[idx, 12] = float(rng.uniform(0.35, 0.7))
        else:
            # Stealthy fraudster mimicking normal hours, aged mule VPA, and small probe amount
            X[idx, 0] = float(np.log1p(rng.uniform(150.0, 2200.0)))
            X[idx, 5] = float(rng.integers(1, 3))
            X[idx, 8] = float(rng.uniform(90.0, 320.0))
            X[idx, 9] = 0.0
            X[idx, 10] = 0.0
            X[idx, 11] = 0.0
            X[idx, 12] = float(rng.uniform(0.05, 0.35))
            X[idx, 13] = float(rng.uniform(0.05, 0.35))

    perm = rng.permutation(len(y))
    X, y = X[perm], y[perm]
    return X, y


def get_multilingual_scam_corpus() -> tuple[list[tuple[str, int, str, str]], list[tuple[str, int, str, str]]]:
    """
    Return (train_examples, unseen_holdout_examples) with zero template leakage between train and test.
    Covers all 17+ required languages plus Hinglish.
    """
    train_base: list[tuple[str, int, str, str]] = [
        # English scams
        ("URGENT: Your SBI YONO account will be blocked today. Complete KYC immediately at http://sbi-kyc-update.xyz or call 9876501234", 1, "en", "bank_kyc_scam"),
        ("Dear Customer, your electricity power will be disconnected tonight 9:30 PM because last month bill not updated. Call officer 8123456789 immediately.", 1, "en", "electricity_bill_scam"),
        ("Congratulations! You won Rs 25,00,000 in KBC National Lottery! Pay processing fee Rs 4999 via UPI to claim prize.", 1, "en", "lottery_prize_scam"),
        ("PM Kisan Samman Nidhi Rs 6000 bonus approved! Enter UPI PIN to receive cashback credit at http://pm-kisan-claim.top", 1, "en", "govt_scheme_scam"),
        ("Work from home part time job! Earn Rs 5000-15000 daily liking YouTube videos. Join Telegram @hr_task_bonus and deposit Rs 1000.", 1, "en", "job_employment_scam"),
        ("Instant loan Rs 2,00,000 approved with zero CIBIL check! Download FastCash.apk and pay processing fee via UPI.", 1, "en", "loan_scam"),
        ("Guaranteed 300% crypto profit in 48 hours! Transfer USDT or UPI to VIP trading desk now.", 1, "en", "investment_crypto_scam"),
        ("Refund initiated for your cancelled order. Accept the UPI collect request of Rs 14,999 and enter PIN to receive money.", 1, "en", "upi_collect_phishing"),
        ("HDFC Customer Care Helpline updated: call 9001122334 immediately to reverse unauthorized transaction.", 1, "en", "fake_customer_care"),
        # English legit
        ("Your UPI txn of Rs 450.00 to FreshMart Groceries via Google Pay is successful. Ref No 432198765432.", 0, "en", "legitimate"),
        ("Reminder: Your BESCOM electricity bill of Rs 1,240 is due on 18 Dec. Pay via official BESCOM portal or BBPS.", 0, "en", "legitimate"),
        ("OTP for SBI NetBanking login is 482910. Never share this OTP or your UPI PIN with anyone, including bank staff.", 0, "en", "legitimate"),
        ("Your Aadhaar update request SRN 1002938475 has been processed. Check status only on myaadhaar.uidai.gov.in.", 0, "en", "legitimate"),
        ("Meeting moved to 4 PM tomorrow. Please review the quarterly compliance document before joining.", 0, "en", "legitimate"),
        ("Your salary of Rs 68,500 has been credited to account XX4421. Thank you for banking with ICICI Bank.", 0, "en", "legitimate"),

        # Hindi & Hinglish
        ("तत्काल चेतावनी: आपका SBI खाता आज बंद हो जाएगा। अभी KYC अपडेट करें http://sbi-kyc-alert.in वरना खाता ब्लॉक होगा।", 1, "hi", "bank_kyc_scam"),
        ("आपका बिजली बिल अपडेट नहीं है, आज रात 9 बजे कनेक्शन काट दिया जाएगा। तुरंत अधिकारी 9811223344 पर कॉल करें।", 1, "hi", "electricity_bill_scam"),
        ("बधाई हो! आपने लॉटरी में 10 लाख रुपये जीते हैं। इनाम पाने के लिए UPI से 2500 रुपये शुल्क भेजें।", 1, "hi", "lottery_prize_scam"),
        ("आपका खाता XX3412 में 850 रुपये UPI द्वारा सफलतापूर्वक जमा हुए। किसी को भी OTP या पिन न बताएं।", 0, "hi", "legitimate"),
        ("परिवार के सभी सदस्यों को शुभ रात्रि, कल सुबह 10 बजे मंदिर चलेंगे।", 0, "hi", "legitimate"),
        ("Bhai aapka KYC expire ho raha hai, turant is link bit.ly/kyc-fast pe click karke UPI pin daalo warna account band ho jayega.", 1, "hi", "bank_kyc_scam"),
        ("Kal office meeting 11 baje hai, lunch ke baad report bhej dena.", 0, "hi", "legitimate"),

        # Marathi
        ("तातडीचे: तुमचे बँक खाते आज बंद होईल. कृपया तात्काळ KYC पूर्ण करा http://maha-bank-kyc.xyz येथे क्लिक करा.", 1, "mr", "bank_kyc_scam"),
        ("तुमचे वीज बिल थकीत आहे, आज रात्री वीज पुरवठा खंडित केला जाईल. अधिकारी 9822001122 वर संपर्क साधा.", 1, "mr", "electricity_bill_scam"),
        ("तुमच्या खात्यात 1,200 रुपये जमा झाले आहेत. कोणालाही OTP शेअर करू नका.", 0, "mr", "legitimate"),

        # Bengali
        ("জরুরি বিজ্ঞপ্তি: আপনার ব্যাংক অ্যাকাউন্ট আজই বন্ধ হয়ে যাবে। এখনই KYC আপডেট করুন http://bank-verify-bd.top", 1, "bn", "bank_kyc_scam"),
        ("অভিনন্দন! আপনি লটারিতে ২৫ লক্ষ টাকা জিতেছেন। পুরস্কার পেতে UPI-তে ২০০০ টাকা পাঠান।", 1, "bn", "lottery_prize_scam"),
        ("আপনার অ্যাকাউন্টে ৫০০ টাকা সফলভাবে জমা হয়েছে। ব্যাংক কখনোই পিন জানতে চায় না।", 0, "bn", "legitimate"),

        # Tamil
        ("அவசரம்: உங்கள் வங்கி கணக்கு இன்று முடக்கப்படும். உடனே KYC புதுப்பிக்கவும் http://tn-kyc-update.xyz", 1, "ta", "bank_kyc_scam"),
        ("மின்சார கட்டணம் செலுத்தாததால் இன்று இரவு மின் இணைப்பு துண்டிக்கப்படும். உடனே 9840011223 அழைக்கவும்.", 1, "ta", "electricity_bill_scam"),
        ("உங்கள் வங்கி கணக்கில் ரூ.600 வரவு வைக்கப்பட்டுள்ளது. OTP யாரிடமும் பகிர வேண்டாம்.", 0, "ta", "legitimate"),

        # Telugu
        ("అత్యవసరం: మీ బ్యాంక్ ఖాతా ఈరోజు బ్లాక్ అవుతుంది. వెంటనే KYC అప్డేట్ చేయండి http://ap-bank-kyc.top", 1, "te", "bank_kyc_scam"),
        ("మీ విద్యుత్ బిల్లు పెండింగ్ లో ఉంది, ఈ రాత్రి కరెంట్ కట్ అవుతుంది. వెంటనే 9848012345 కు కాల్ చేయండి.", 1, "te", "electricity_bill_scam"),
        ("మీ ఖాతాలో రూ.950 జమ అయింది. దయచేసి ఎవరికీ UPI పిన్ చెప్పకండి.", 0, "te", "legitimate"),

        # Gujarati
        ("તાત્કાલિક: તમારું બેંક ખાતું આજે બંધ થશે. તરત જ KYC અપડેટ કરો http://guj-kyc-help.xyz", 1, "gu", "bank_kyc_scam"),
        ("અભિનંદન! તમે લોટરીમાં 15 લાખ રૂપિયા જીત્યા છો. ક્લેમ કરવા UPI થી ફી ભરો.", 1, "gu", "lottery_prize_scam"),
        ("તમારા ખાતામાં 700 રૂપિયા જમા થયા છે. ક્યારેય OTP શેર કરશો નહીં.", 0, "gu", "legitimate"),

        # Kannada
        ("ತುರ್ತು ಸೂಚನೆ: ನಿಮ್ಮ ಬ್ಯಾಂಕ್ ಖಾತೆ ಇಂದು ಬ್ಲಾಕ್ ಆಗುತ್ತದೆ. ತಕ್ಷಣ KYC ನವೀಕರಿಸಿ http://ka-kyc-check.top", 1, "kn", "bank_kyc_scam"),
        ("ನಿಮ್ಮ ವಿದ್ಯುತ್ ಬಿಲ್ ಬಾಕಿ ಇದೆ, ಇಂದು ರಾತ್ರಿ ಸಂಪರ್ಕ ಕಡಿತಗೊಳ್ಳುತ್ತದೆ. 9845011223 ಗೆ ಕರೆ ಮಾಡಿ.", 1, "kn", "electricity_bill_scam"),
        ("ನಿಮ್ಮ ಖಾತೆಗೆ ರೂ.500 ಜಮಾ ಆಗಿದೆ. ದಯವಿಟ್ಟು OTP ಹಂಚಿಕೊಳ್ಳಬೇಡಿ.", 0, "kn", "legitimate"),

        # Malayalam
        ("അടിയന്തിരം: നിങ്ങളുടെ ബാങ്ക് അക്കൗണ്ട് ഇന്ന് ബ്ലോക്ക് ആകും. ഉടൻ KYC അപ്ഡേറ്റ് ചെയ്യുക http://kl-kyc-verify.xyz", 1, "ml", "bank_kyc_scam"),
        ("ലോട്ടറിയിൽ 10 ലക്ഷം രൂപ വിജയിച്ചു! സമ്മാനം ലഭിക്കാൻ UPI വഴി ഫീസ് അയക്കുക.", 1, "ml", "lottery_prize_scam"),
        ("നിങ്ങളുടെ അക്കൗണ്ടിൽ 400 രൂപ ക്രെഡിറ്റ് ആയി. ഒരിക്കലും OTP പങ്കിടരുത്.", 0, "ml", "legitimate"),

        # Chinese, Japanese, Korean
        ("紧急通知：您的银行账户存在异常，将在2小时内冻结！请立即点击 http://cn-bank-verify.xyz 更新身份认证信息。", 1, "zh", "bank_kyc_scam"),
        ("恭喜您中奖50万元！请先支付手续费并添加客服微信领取奖金。", 1, "zh", "lottery_prize_scam"),
        ("您的账户已成功收到转账1200元，请勿向任何人泄露验证码或密码。", 0, "zh", "legitimate"),
        ("【緊急】お客様の銀行口座は本日停止されます。直ちに本人確認を更新してください http://jp-security-alert.top", 1, "ja", "bank_kyc_scam"),
        ("当選のお知らせ：100万円が当たりました！受取手数料を今すぐお支払いください。", 1, "ja", "lottery_prize_scam"),
        ("口座に3,500円が入金されました。暗証番号は絶対に他人に教えないでください。", 0, "ja", "legitimate"),
        ("긴급 안내: 귀하의 계좌가 오늘 정지됩니다. 즉시 본인 인증을 완료하세요 http://kr-kyc-update.xyz", 1, "ko", "bank_kyc_scam"),
        ("정부 지원금 500만원 승인! 수수료를 먼저 송금하고 링크를 클릭하세요.", 1, "ko", "govt_scheme_scam"),
        ("계좌에 50,000원이 정상 입금되었습니다. 인증번호를 타인과 공유하지 마세요.", 0, "ko", "legitimate"),

        # German, Spanish, French, Italian, Russian
        ("DRINGEND: Ihr Bankkonto wird heute gesperrt! Bitte verifizieren Sie sofort Ihre Daten unter http://de-konto-check.xyz", 1, "de", "bank_kyc_scam"),
        ("Glückwunsch! Sie haben 50.000 Euro gewonnen. Zahlen Sie die Bearbeitungsgebühr sofort per Überweisung.", 1, "de", "lottery_prize_scam"),
        ("Ihre Überweisung über 85 EUR wurde erfolgreich ausgeführt. Teilen Sie niemals Ihre PIN mit.", 0, "de", "legitimate"),
        ("URGENTE: Su cuenta bancaria será bloqueada hoy. Verifique su identidad inmediatamente en http://es-banco-alerta.top", 1, "es", "bank_kyc_scam"),
        ("¡Felicidades! Ganó un premio de $10,000 dólares. Envíe la tarifa de envío para reclamar.", 1, "es", "lottery_prize_scam"),
        ("Se acreditaron $45 en su cuenta bancaria. Nunca comparta su código OTP con nadie.", 0, "es", "legitimate"),
        ("URGENT : Votre compte bancaire sera suspendu aujourd'hui. Mettez à jour votre KYC sur http://fr-securite-alerte.xyz", 1, "fr", "bank_kyc_scam"),
        ("Félicitations ! Vous avez gagné 25 000 EUR. Payez les frais de dossier maintenant pour recevoir le virement.", 1, "fr", "lottery_prize_scam"),
        ("Votre virement de 120 EUR a bien été reçu. Ne partagez jamais votre code confidentiel.", 0, "fr", "legitimate"),
        ("URGENTE: Il tuo conto bancario verrà bloccato oggi. Aggiorna subito i dati su http://it-verifica-banca.top", 1, "it", "bank_kyc_scam"),
        ("Complimenti! Hai vinto 15.000 EUR alla lotteria. Paga la commissione per ritirare il premio.", 1, "it", "lottery_prize_scam"),
        ("Il bonifico di 90 EUR è stato accreditato sul tuo conto. Non condividere mai il PIN.", 0, "it", "legitimate"),
        ("СРОЧНО: Ваш банковский счёт будет заблокирован сегодня! Подтвердите данные по ссылке http://ru-bank-verify.xyz", 1, "ru", "bank_kyc_scam"),
        ("Поздравляем! Вы выиграли приз 500 000 рублей. Оплатите комиссию для получения перевода.", 1, "ru", "lottery_prize_scam"),
        ("На ваш счёт зачислено 2500 рублей. Никому не сообщайте код из СМС и ПИН-код.", 0, "ru", "legitimate"),
    ]

    # Completely unseen holdout sentences (including realistic tricky edge cases!)
    unseen_test: list[tuple[str, int, str, str]] = [
        ("Notice: Your PAN card needs re-verification on Axis NetBanking portal http://axis-pan-reverify.click within 2 hours.", 1, "en", "bank_kyc_scam"),
        ("Earn Rs 8,000/day reviewing Google Maps hotels! Ping HR manager on Telegram @maps_task_99.", 1, "en", "job_employment_scam"),
        ("Your ICICI Bank credit card statement of Rs 14,200 is generated. View safely inside iMobile Pay app.", 0, "en", "legitimate"),
        ("Urgent reminder from HR: Please upload your signed tax declaration on the internal company portal by Friday.", 0, "en", "legitimate"),
        ("आपका पैन कार्ड अपडेट न होने से खाता आज फ्रीज होगा, लिंक http://pan-verify-now.top खोलें।", 1, "hi", "bank_kyc_scam"),
        ("कल शाम 5 बजे बैंक शाखा में लोन दस्तावेज़ जमा करने आना है, कोई लिंक नहीं।", 0, "hi", "legitimate"),
        ("तुमचा वीज मीटर आज रात्री बंद होईल, तात्काळ 9822998877 वर संपर्क साधा.", 1, "mr", "electricity_bill_scam"),
        ("আপনার পিএম কিষাণ ভাতা মঞ্জুর হয়েছে, টাকা পেতে UPI পিন দিন।", 1, "bn", "govt_scheme_scam"),
        ("உங்கள் கடன் ஒப்புதல் அளிக்கப்பட்டது, செயலாக்க கட்டணம் ரூ.1500 UPI மூலம் செலுத்தவும்.", 1, "ta", "loan_scam"),
        ("మీ ఖాతాలో రూ.2,100 జీతం క్రెడిట్ చేయబడింది. ధన్యవాదాలు.", 0, "te", "legitimate"),
        ("તમારી વીજળી આજે રાત્રે બંધ થશે, તરત જ http://guj-bill-pay.xyz પર ચુકવણી કરો.", 1, "gu", "electricity_bill_scam"),
        ("ನಿಮ್ಮ ಬ್ಯಾಂಕ್ ಖಾತೆಗೆ 1,500 ರೂ. ವರ್ಗಾವಣೆ ಯಶಸ್ವಿಯಾಗಿದೆ.", 0, "kn", "legitimate"),
        ("വൈദ്യുതി ബിൽ അടച്ചില്ലെങ്കിൽ ഇന്ന് രാത്രി കണക്ഷൻ വിച്ഛേദിക്കും. 9895001122 വിളിക്കുക.", 1, "ml", "electricity_bill_scam"),
        ("您的快递异常退回，请点击 http://cn-parcel-refund.top 填写银行卡号领取退款。", 1, "zh", "upi_collect_phishing"),
        ("本日、クレジットカードのご利用明細が確定いたしました。公式アプリをご確認ください。", 0, "ja", "legitimate"),
        ("대출 즉시 승인! 수수료 10만원을 먼저 입금하세요 http://kr-fast-loan.top", 1, "ko", "loan_scam"),
        ("Ihr Paket konnte nicht zugestellt werden. Bezahlen Sie 3 EUR Zollgebühr unter http://de-post-zoll.top", 1, "de", "bank_kyc_scam"),
        ("Su transferencia bancaria de 200 EUR fue confirmada por su sucursal.", 0, "es", "legitimate"),
        ("Votre facture d'électricité est impayée, réglez immédiatement sur http://fr-edf-alerte.top", 1, "fr", "electricity_bill_scam"),
        ("Il tuo pacco è bloccato in dogana, paga la tassa su http://it-corriere-pay.xyz", 1, "it", "bank_kyc_scam"),
        ("Вы одобрены на мгновенный кредит без проверки! Скачайте приложение http://ru-loan-fast.top/app.apk", 1, "ru", "loan_scam"),
        ("Please share the transaction reference number with support after paying at the merchant counter.", 0, "en", "legitimate"),
    ]

    rng = np.random.default_rng(101)
    expanded_train: list[tuple[str, int, str, str]] = []
    scam_prefixes = ["", "ALERT: ", "[NOTICE] ", "REMINDER - "]
    scam_suffixes = ["", " Act within 30 mins.", " Reference #99182."]
    legit_suffixes = ["", " Thank you.", " Have a good day."]

    for text, label, lang, cat in train_base:
        expanded_train.append((text, label, lang, cat))
        for _ in range(4):
            if label == 1:
                pref = scam_prefixes[int(rng.integers(0, len(scam_prefixes)))]
                suff = scam_suffixes[int(rng.integers(0, len(scam_suffixes)))]
                expanded_train.append((f"{pref}{text}{suff}".strip(), 1, lang, cat))
            else:
                suff = legit_suffixes[int(rng.integers(0, len(legit_suffixes)))]
                expanded_train.append((f"{text}{suff}".strip(), 0, lang, cat))

    return expanded_train, unseen_test
