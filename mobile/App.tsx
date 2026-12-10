/**
 * Android-first React Native (Expo) Citizen Cyber Safety App
 * Enforces explicit consent before scanning shared SMS/messages and uses Expo SecureStore for session tokens.
 */
import React, { useState } from "react";
import {
  Alert,
  SafeAreaView,
  ScrollView,
  StyleSheet,
  Switch,
  Text,
  TextInput,
  TouchableOpacity,
  View,
} from "react-native";
import * as SecureStore from "expo-secure-store";

const API_BASE = process.env.EXPO_PUBLIC_API_URL || "http://10.0.2.2:8000/api/v1";

export default function App() {
  const [phone, setPhone] = useState("9876543210");
  const [otp, setOtp] = useState("123456");
  const [token, setToken] = useState<string | null>(null);
  const [smsConsent, setSmsConsent] = useState(false);
  const [activeTab, setActiveTab] = useState<"sms" | "url" | "upi" | "report">("sms");
  const [inputValue, setInputValue] = useState("");
  const [result, setResult] = useState<any>(null);

  const verifyOtp = async () => {
    try {
      const res = await fetch(`${API_BASE}/auth/citizen/verify-otp`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          phone_number: phone,
          otp_code: otp,
          sms_scan_consent: smsConsent,
          preferred_language: "en",
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Login failed");
      await SecureStore.setItemAsync("sentinel_token", data.access_token);
      setToken(data.access_token);
      Alert.alert("Verified", "Citizen session secured in hardware-backed SecureStore.");
    } catch (err: any) {
      Alert.alert("Auth Error", err.message);
    }
  };

  const runAnalysis = async () => {
    try {
      let url = `${API_BASE}/analyze/message`;
      let options: RequestInit = { method: "POST", headers: { "Content-Type": "application/json" } };
      if (token) {
        (options.headers as Record<string, string>)["Authorization"] = `Bearer ${token}`;
      }

      if (activeTab === "sms") {
        if (!smsConsent) {
          Alert.alert(
            "Consent Required",
            "Message scanning is strictly permission-based. Enable explicit consent first."
          );
          return;
        }
        options.body = JSON.stringify({
          message_text: inputValue,
          source_channel: "sms",
          consent_confirmed: smsConsent,
        });
      } else if (activeTab === "url") {
        url = `${API_BASE}/analyze/url`;
        options.body = JSON.stringify({ url: inputValue });
      } else if (activeTab === "upi") {
        url = `${API_BASE}/upi/check/${encodeURIComponent(inputValue)}`;
        options = { method: "GET" };
      } else {
        url = `${API_BASE}/reports`;
        options.body = JSON.stringify({
          fraud_category: "bank_kyc_scam",
          entity_type: "upi_id",
          entity_value: inputValue,
          evidence_description: "Submitted via Android Citizen Cyber Safety App",
          amount_lost_inr: 0,
        });
      }

      const res = await fetch(url, options);
      const data = await res.json();
      setResult(data);
    } catch (err: any) {
      Alert.alert("Network Error", err.message);
    }
  };

  return (
    <SafeAreaView style={styles.root}>
      <ScrollView contentContainerStyle={styles.container}>
        <Text style={styles.brand}>SENTINEL-UPI CITIZEN GUARD</Text>
        <Text style={styles.sub}>MeitY • I4C • NPCI • RBI Cyber Safety Mobile App</Text>

        <View style={styles.card}>
          <Text style={styles.cardTitle}>Permission-Based Protection</Text>
          <View style={styles.row}>
            <Text style={styles.label}>Explicit Consent to Scan Shared SMS</Text>
            <Switch value={smsConsent} onValueChange={setSmsConsent} />
          </View>
          {!token && (
            <View style={{ marginTop: 10 }}>
              <TextInput
                style={styles.input}
                value={phone}
                onChangeText={setPhone}
                placeholder="Mobile Number"
                placeholderTextColor="#64748b"
              />
              <TextInput
                style={styles.input}
                value={otp}
                onChangeText={setOtp}
                placeholder="OTP (Sandbox: 123456)"
                placeholderTextColor="#64748b"
              />
              <TouchableOpacity style={styles.btn} onPress={verifyOtp}>
                <Text style={styles.btnText}>Verify Mobile OTP</Text>
              </TouchableOpacity>
            </View>
          )}
        </View>

        <View style={styles.tabRow}>
          {(["sms", "url", "upi", "report"] as const).map((tab) => (
            <TouchableOpacity
              key={tab}
              onPress={() => {
                setActiveTab(tab);
                setResult(null);
              }}
              style={[styles.tabBtn, activeTab === tab && styles.tabBtnActive]}
            >
              <Text style={styles.tabText}>{tab.toUpperCase()}</Text>
            </TouchableOpacity>
          ))}
        </View>

        <View style={styles.card}>
          <TextInput
            style={[styles.input, { minHeight: 90 }]}
            multiline
            value={inputValue}
            onChangeText={setInputValue}
            placeholder={
              activeTab === "sms"
                ? "Paste SMS or WhatsApp message..."
                : activeTab === "url"
                ? "Enter suspicious URL..."
                : "Enter UPI ID (e.g. fraud@ybl)..."
            }
            placeholderTextColor="#64748b"
          />
          <TouchableOpacity style={styles.btn} onPress={runAnalysis}>
            <Text style={styles.btnText}>
              {activeTab === "report" ? "Submit Fraud Report" : "Run Real-Time AI Scan"}
            </Text>
          </TouchableOpacity>
        </View>

        {result && (
          <View style={styles.card}>
            <Text style={styles.resultTitle}>
              {result.risk_level || result.status} ({result.fraud_probability ?? result.risk_score ?? "-"} / 100)
            </Text>
            <Text style={styles.bodyText}>{result.alert_headline || result.privacy_notice}</Text>
            <Text style={styles.actionText}>{result.recommended_action}</Text>
          </View>
        )}

        <View style={styles.emergency}>
          <Text style={styles.emTitle}>Cybercrime Emergency Helpline: Dial 1930</Text>
          <Text style={styles.bodyText}>India: cybercrime.gov.in • USA: ic3.gov</Text>
        </View>
      </ScrollView>
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  root: { flex: 1, backgroundColor: "#050b16" },
  container: { padding: 16, gap: 14 },
  brand: { color: "#38bdf8", fontSize: 18, fontWeight: "700" },
  sub: { color: "#94a3b8", fontSize: 12, marginBottom: 4 },
  card: { backgroundColor: "#0b1526", borderRadius: 12, padding: 14, borderWidth: 1, borderColor: "#1e293b" },
  cardTitle: { color: "#fff", fontWeight: "600", fontSize: 14, marginBottom: 8 },
  row: { flexDirection: "row", justifyContent: "space-between", alignItems: "center" },
  label: { color: "#cbd5e1", fontSize: 12, flex: 1, paddingRight: 8 },
  input: {
    backgroundColor: "#020617",
    borderColor: "#334155",
    borderWidth: 1,
    borderRadius: 8,
    color: "#fff",
    padding: 10,
    fontSize: 13,
    marginBottom: 8,
  },
  btn: { backgroundColor: "#0284c7", padding: 12, borderRadius: 8, alignItems: "center" },
  btnText: { color: "#fff", fontWeight: "600", fontSize: 13 },
  tabRow: { flexDirection: "row", gap: 8 },
  tabBtn: { flex: 1, paddingVertical: 10, borderRadius: 8, backgroundColor: "#0b1526", alignItems: "center", borderWidth: 1, borderColor: "#1e293b" },
  tabBtnActive: { borderColor: "#38bdf8", backgroundColor: "#0c4a6e" },
  tabText: { color: "#e2e8f0", fontSize: 11, fontWeight: "600" },
  resultTitle: { color: "#f8fafc", fontSize: 15, fontWeight: "700", marginBottom: 6 },
  bodyText: { color: "#cbd5e1", fontSize: 12, marginBottom: 6 },
  actionText: { color: "#67e8f9", fontSize: 12 },
  emergency: { backgroundColor: "#3b0a17", borderRadius: 12, padding: 14, borderWidth: 1, borderColor: "#be123c" },
  emTitle: { color: "#fda4af", fontWeight: "700", fontSize: 13, marginBottom: 4 },
});
