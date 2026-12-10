export type UiLang = "en" | "hi" | "mr" | "ta" | "zh" | "de" | "es";

export const UI_LANGUAGE_OPTIONS: { code: UiLang; label: string }[] = [
  { code: "en", label: "English" },
  { code: "hi", label: "हिन्दी (Hindi)" },
  { code: "mr", label: "मराठी (Marathi)" },
  { code: "ta", label: "தமிழ் (Tamil)" },
  { code: "zh", label: "中文 (Chinese)" },
  { code: "de", label: "Deutsch (German)" },
  { code: "es", label: "Español (Spanish)" },
];

export const UI_COPY: Record<
  UiLang,
  {
    platformTitle: string;
    citizenPortal: string;
    govSoc: string;
    scanMessageTab: string;
    scanUrlTab: string;
    upiQrTab: string;
    txSimTab: string;
    screenshotTab: string;
    reportTab: string;
    emergencyTitle: string;
    consentLabel: string;
  }
> = {
  en: {
    platformTitle: "National & International Cyber-Financial Threat Intelligence",
    citizenPortal: "Citizen Cyber Safety",
    govSoc: "Government SOC Command",
    scanMessageTab: "Scan Message (SMS / WA)",
    scanUrlTab: "Scan Scam Link",
    upiQrTab: "UPI ID & QR Check",
    txSimTab: "Transaction Risk Engine",
    screenshotTab: "Screenshot Forensics",
    reportTab: "Report Fraud",
    emergencyTitle: "Cybercrime Emergency Response",
    consentLabel: "I explicitly consent to analyze pasted/shared messages for scam detection (DPDP Act compliant)",
  },
  hi: {
    platformTitle: "राष्ट्रीय एवं अंतर्राष्ट्रीय साइबर-वित्तीय सुरक्षा मंच",
    citizenPortal: "नागरिक साइबर सुरक्षा",
    govSoc: "सरकारी SOC डैशबोर्ड",
    scanMessageTab: "संदेश जांचें (SMS/WhatsApp)",
    scanUrlTab: "फर्जी लिंक जांचें",
    upiQrTab: "UPI आईडी और QR जांच",
    txSimTab: "लेनदेन जोखिम इंजन",
    screenshotTab: "स्क्रीनशॉट जांच",
    reportTab: "धोखाधड़ी रिपोर्ट करें",
    emergencyTitle: "आपातकालीन साइबर हेल्पलाइन",
    consentLabel: "मैं घोटाला जांच के लिए साझा संदेश के विश्लेषण की स्पष्ट सहमति देता/देती हूँ",
  },
  mr: {
    platformTitle: "राष्ट्रीय सायबर-आर्थिक सुरक्षा व्यासपीठ",
    citizenPortal: "नागरिक सायबर सुरक्षा",
    govSoc: "शासकीय SOC नियंत्रण",
    scanMessageTab: "संदेश तपासा",
    scanUrlTab: "लिंक तपासा",
    upiQrTab: "UPI व QR तपासणी",
    txSimTab: "व्यवहार जोखीम तपासणी",
    screenshotTab: "स्क्रीनशॉट तपासणी",
    reportTab: "फसवणूक नोंदवा",
    emergencyTitle: "आपत्कालीन सायबर मदत",
    consentLabel: "मी फसवणूक तपासणीसाठी संदेश विश्लेषणास स्पष्ट संमती देतो",
  },
  ta: {
    platformTitle: "தேசிய சைபர்-நிதி பாதுகாப்பு தளம்",
    citizenPortal: "குடிமக்கள் பாதுகாப்பு",
    govSoc: "அரசு SOC மையம்",
    scanMessageTab: "செய்தி சோதனை",
    scanUrlTab: "இணைப்பு சோதனை",
    upiQrTab: "UPI & QR சோதனை",
    txSimTab: "பரிவர்த்தனை அபாயம்",
    screenshotTab: "திரைப்படம் சோதனை",
    reportTab: "மோசடி புகார்",
    emergencyTitle: "அவசர சைபர் உதவி",
    consentLabel: "மோசடி கண்டறிதலுக்காக செய்தியை ஆய்வு செய்ய நான் வெளிப்படையாக சம்மதிக்கிறேன்",
  },
  zh: {
    platformTitle: "国家与国际数字支付反欺诈情报平台",
    citizenPortal: "公民网络安全中心",
    govSoc: "政府安全运营中心",
    scanMessageTab: "短信/消息检测",
    scanUrlTab: "钓鱼链接检测",
    upiQrTab: "UPI与二维码核查",
    txSimTab: "实时交易风险引擎",
    screenshotTab: "支付截图鉴伪",
    reportTab: "举报金融诈骗",
    emergencyTitle: "紧急反诈求助",
    consentLabel: "我明确同意平台分析我提交的消息内容以识别金融诈骗",
  },
  de: {
    platformTitle: "Nationale & Internationale Cyber-Finanz-Plattform",
    citizenPortal: "Bürgerschutz-Portal",
    govSoc: "Behörden-SOC-Zentrale",
    scanMessageTab: "Nachricht prüfen",
    scanUrlTab: "Link-Scanner",
    upiQrTab: "UPI & QR-Prüfung",
    txSimTab: "Transaktions-Risiko",
    screenshotTab: "Screenshot-Forensik",
    reportTab: "Betrug melden",
    emergencyTitle: "Cybercrime-Notfallhilfe",
    consentLabel: "Ich stimme der Analyse der geteilten Nachricht zur Betrugserkennung ausdrücklich zu",
  },
  es: {
    platformTitle: "Plataforma Nacional e Internacional de Ciberinteligencia Financiera",
    citizenPortal: "Seguridad Ciudadana",
    govSoc: "Centro SOC Gubernamental",
    scanMessageTab: "Analizar Mensaje",
    scanUrlTab: "Analizar Enlace",
    upiQrTab: "Verificar UPI y QR",
    txSimTab: "Motor de Transacciones",
    screenshotTab: "Análisis de Captura",
    reportTab: "Reportar Fraude",
    emergencyTitle: "Respuesta de Emergencia",
    consentLabel: "Doy mi consentimiento explícito para analizar el mensaje en busca de estafas",
  },
};
