#include <WiFi.h>
#include <WiFiClientSecure.h>
#include <HTTPClient.h>
#include <SPI.h>
#include <MFRC522.h>
#include <Wire.h>
#include <LiquidCrystal_I2C.h>
#include <ArduinoJson.h>   // versi 7

// WIFI_SSID, WIFI_PASS, WIFI_CHANNEL, API_HOST, DEVICE_KEY ada di secrets.h
#include "secrets.h"

const char* API_ENDPOINT = "/api/v1/tap";
const char* DEVICE_CODE = "GATE-01";

// ---------- Pin ----------
#define SS_PIN    5
#define RST_PIN   4
#define SCK_PIN   18
#define MISO_PIN  19
#define MOSI_PIN  23
#define LCD_SDA   21
#define LCD_SCL   22
#define LED_HIJAU 25
#define LED_BIRU  26
#define LED_MERAH 27

MFRC522 rfid(SS_PIN, RST_PIN);
LiquidCrystal_I2C lcd(0x27, 16, 2);

// ---------- Anti tap ganda ----------
const unsigned long JEDA_KARTU_SAMA = 5000;
String uidTerakhir = "";
unsigned long waktuTapTerakhir = 0;

// ---------- Tampilan ----------
void tampilLCD(const String& baris1, const String& baris2) {
  lcd.clear();
  lcd.setCursor(0, 0);
  lcd.print(baris1.substring(0, 16));
  lcd.setCursor(0, 1);
  lcd.print(baris2.substring(0, 16));
}

void matikanSemuaLed() {
  digitalWrite(LED_HIJAU, LOW);
  digitalWrite(LED_BIRU, LOW);
  digitalWrite(LED_MERAH, LOW);
}

void nyalakanLed(const String& warna) {
  matikanSemuaLed();
  if (warna == "green") digitalWrite(LED_HIJAU, HIGH);
  else if (warna == "blue") digitalWrite(LED_BIRU, HIGH);
  else digitalWrite(LED_MERAH, HIGH);
}

void tampilSiap() {
  matikanSemuaLed();
  tampilLCD("E-LOGBOOK RFID", "Tempelkan Kartu");
  Serial.println("\nSistem siap digunakan.");
}

// ---------- WiFi ----------
void hubungkanWiFi() {
  tampilLCD("Menghubungkan", "WiFi...");

  for (int percobaan = 1; percobaan <= 3; percobaan++) {
    Serial.printf("\nMenghubungkan WiFi (percobaan %d)", percobaan);

    WiFi.disconnect(true);
    delay(500);
    WiFi.mode(WIFI_STA);
    delay(500);
    WiFi.begin(WIFI_SSID, WIFI_PASS, WIFI_CHANNEL);

    for (int i = 0; i < 40 && WiFi.status() != WL_CONNECTED; i++) {
      delay(500);
      Serial.print(".");
    }

    if (WiFi.status() == WL_CONNECTED) {
      Serial.print("\nWiFi terhubung, IP: ");
      Serial.println(WiFi.localIP());
      tampilLCD("WiFi Terhubung", "Berhasil");
      delay(1000);
      return;
    }

    Serial.printf("\nGagal, status WiFi: %d\n", WiFi.status());
  }

  tampilLCD("WiFi Gagal", "Periksa koneksi");
  delay(1000);
}

// ---------- HTTPS ----------
void siapkanKoneksi(WiFiClientSecure& client, HTTPClient& http) {
  client.setInsecure();             // hanya untuk tes/simulasi
  client.setHandshakeTimeout(30);   // detik
  http.setConnectTimeout(20000);    // milidetik
  http.setTimeout(15000);
  http.setReuse(false);
}

void cetakError(WiFiClientSecure& client, HTTPClient& http, int code) {
  char pesan[128] = "";
  int err = client.lastError(pesan, sizeof(pesan));
  Serial.println(http.errorToString(code));
  Serial.printf("TLS error %d: %s\n", err, pesan);
}

void tesTLS(const char* host) {
  WiFiClientSecure client;
  client.setInsecure();
  client.setHandshakeTimeout(30);

  Serial.printf("Tes TLS %s : ", host);
  if (client.connect(host, 443)) {
    Serial.println("BERHASIL");
  } else {
    char pesan[128] = "";
    int err = client.lastError(pesan, sizeof(pesan));
    Serial.printf("GAGAL %d %s\n", err, pesan);
  }
  client.stop();
}

// ---------- RFID ----------
String bacaUID() {
  String uid = "";
  for (byte i = 0; i < rfid.uid.size; i++) {
    if (rfid.uid.uidByte[i] < 0x10) uid += "0";
    uid += String(rfid.uid.uidByte[i], HEX);
  }
  uid.toUpperCase();
  return uid;
}

void prosesResponse(const String& response) {
  JsonDocument doc;
  if (deserializeJson(doc, response)) {
    nyalakanLed("red");
    tampilLCD("JSON Error", "Response Error");
    return;
  }

  String action = doc["action"] | "deny";
  String reason = doc["reason"] | "";
  String warna  = doc["led"]    | "red";
  String nama   = doc["nama"]   | "Tidak dikenal";
  String plat   = doc["plat"]   | "-";

  nyalakanLed(warna);

  if (action == "check_in") tampilLCD("MASUK: " + nama, plat);
  else if (action == "check_out") tampilLCD("KELUAR: " + nama, plat);
  else tampilLCD("AKSES DITOLAK", reason);
}

void kirimTap(const String& uid) {
  if (WiFi.status() != WL_CONNECTED) {
    hubungkanWiFi();
    if (WiFi.status() != WL_CONNECTED) return;
  }

  tampilLCD("Mengirim Data", "UID: " + uid);

  JsonDocument requestDoc;
  requestDoc["device_code"] = DEVICE_CODE;
  requestDoc["uid"] = uid;

  String body;
  serializeJson(requestDoc, body);
  Serial.println("Request: " + body);

  int code = -1;

  // Diulang hanya jika koneksi gagal tersambung (-1), request belum terkirim
  for (int percobaan = 1; percobaan <= 3 && code == -1; percobaan++) {
    WiFiClientSecure client;
    HTTPClient http;
    siapkanKoneksi(client, http);

    if (!http.begin(client, String(API_HOST) + API_ENDPOINT)) break;

    http.addHeader("Content-Type", "application/json");
    http.addHeader("X-Device-Key", DEVICE_KEY);

    code = http.POST(body);
    Serial.printf("Percobaan %d, HTTP Code: %d\n", percobaan, code);

    if (code > 0) {
      String response = http.getString();
      Serial.println("Response: " + response);

      if (code == 200) {
        prosesResponse(response);
      } else {
        nyalakanLed("red");
        tampilLCD("HTTP Error", String(code));
      }
    } else {
      cetakError(client, http, code);
    }

    http.end();
    if (code == -1) delay(2000);
  }

  if (code <= 0) {
    nyalakanLed("red");
    tampilLCD("Server Gagal", "Code " + String(code));
  }
}

// ---------- Setup & loop ----------
void setup() {
  Serial.begin(115200);

  pinMode(LED_HIJAU, OUTPUT);
  pinMode(LED_BIRU, OUTPUT);
  pinMode(LED_MERAH, OUTPUT);
  matikanSemuaLed();

  Wire.begin(LCD_SDA, LCD_SCL);
  lcd.init();
  lcd.backlight();
  tampilLCD("E-LOGBOOK RFID", "Memulai Sistem");

  delay(1000);
  hubungkanWiFi();
  if (WiFi.status() == WL_CONNECTED) {
    tampilLCD("Tes Koneksi", "HTTPS");
    tesTLS("www.google.com");
    tesTLS(String(API_HOST).substring(8).c_str());  // buang "https://"
  }

  SPI.begin(SCK_PIN, MISO_PIN, MOSI_PIN, SS_PIN);
  rfid.PCD_Init();
  Serial.print("RC522 Version: 0x");
  Serial.println(rfid.PCD_ReadRegister(rfid.VersionReg), HEX);

  tampilSiap();
}

void loop() {
  if (WiFi.status() != WL_CONNECTED) {
    hubungkanWiFi();
    if (WiFi.status() == WL_CONNECTED) tampilSiap();
  }

  if (!rfid.PICC_IsNewCardPresent() || !rfid.PICC_ReadCardSerial()) return;

  String uid = bacaUID();
  bool tapGanda = uid == uidTerakhir &&
                  millis() - waktuTapTerakhir < JEDA_KARTU_SAMA;

  if (!tapGanda) {
    Serial.println("\nKartu terdeteksi, UID: " + uid);
    kirimTap(uid);
    delay(2500);
    tampilSiap();
    uidTerakhir = uid;
    waktuTapTerakhir = millis();
  }

  rfid.PICC_HaltA();
  rfid.PCD_StopCrypto1();
}
