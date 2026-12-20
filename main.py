
import os
import json
import requests
import pandas as pd
import matplotlib.pyplot as plt
from dotenv import load_dotenv
from pathlib import Path
from datetime import datetime, timezone

base_dir = Path(__file__).resolve().parent
logs_file = base_dir / "logs" / "suricata_logs.json"
report_file = base_dir / "reports" / "threat_report.json"
chart_file = base_dir / "reports" / "threats_chart.png"
api_url = "https://vulners.com/api/v3/search/lucene/"
dns_threshold = 5
risk_threshold = 20
severity_points = {1: 10, 2: 5, 3: 2, 4: 1}

def load_configuration():
    load_dotenv(base_dir / ".env")
    api_key = os.getenv("vulners_api_key")
    if not api_key:
        raise ValueError("Не найден ключ Vulners API в файле .env")
    return api_key

def load_logs():
    with open(logs_file, "r", encoding="utf-8") as file:
        logs = json.load(file)
    print(f"Загружено событий Suricata: {len(logs)}")
    return logs

def analyze_logs(logs):
    alert_records = []
    dns_records = []
    for event in logs:
        if event.get("event_type") == "alert":
            alert = event.get("alert", {})
            severity = alert.get("severity")
            ip = event.get("src_ip")
            if ip and severity in severity_points:
                alert_records.append({
                    "ip": ip,
                    "severity": severity,
                    "points": severity_points[severity],
                    "signature": alert.get("signature", "Неизвестное событие")
                })
        elif event.get("event_type") == "dns":
            ip = event.get("src_ip")
            if ip:
                dns_records.append({
                    "ip": ip,
                    "domain": event.get("dns", {}).get("rrname", "Неизвестный домен")
                })
    if alert_records:
        alert_df = pd.DataFrame(alert_records)
        ip_analysis = alert_df.groupby("ip").agg(
            events=("severity", "count"),
            risk_score=("points", "sum"),
            critical_events=("severity", lambda values: int((values == 1).sum()))
        ).reset_index()
        ip_analysis = ip_analysis.sort_values("risk_score", ascending=False)
    else:
        ip_analysis = pd.DataFrame(
            columns=["ip", "events", "risk_score", "critical_events"]
        )
    if dns_records:
        dns_df = pd.DataFrame(dns_records)
        dns_analysis = dns_df.groupby("ip").agg(
            dns_requests=("domain", "count"),
            unique_domains=("domain", "nunique")
        ).reset_index()
        dns_analysis["suspicious"] = dns_analysis["dns_requests"] >= dns_threshold
        dns_analysis = dns_analysis.sort_values("dns_requests", ascending=False)
    else:
        dns_analysis = pd.DataFrame(
            columns=["ip", "dns_requests", "unique_domains", "suspicious"]
        )
    print(f"Проанализировано IP с alert-событиями: {len(ip_analysis)}")
    print(f"Проанализировано IP с DNS-запросами: {len(dns_analysis)}")
    return ip_analysis, dns_analysis

def get_vulnerabilities(api_key):
    headers = {
        "X-Api-Key": api_key,
        "Content-Type": "application/json"
    }
    payload = {
        "query": "type:cve",
        "skip": 0,
        "size": 20,
        "fields": ["id", "title", "cvss", "cvss3", "type"]
    }
    try:
        response = requests.post(api_url, headers=headers, json=payload, timeout=20)
        response.raise_for_status()
        data = response.json()
        if data.get("result") != "OK":
            print(
                "Vulners вернул ошибку:",
                data.get("data", {}).get("error", "Неизвестная ошибка")
            )
            return []
        records = data.get("data", {}).get("search", [])
        print(f"Получено записей Vulners: {len(records)}")
        return records
    except requests.RequestException as error:
        print(f"Ошибка обращения к Vulners: {error}")
    except ValueError:
        print("Не удалось обработать ответ Vulners.")
    return []


def analyze_vulnerabilities(records):
    vulnerabilities = []
    for record in records:
        source = record.get("_source", record)
        cvss = source.get("cvss3", {})
        if not isinstance(cvss, dict) or not cvss.get("score"):
            cvss = source.get("cvss", {})
        if not isinstance(cvss, dict):
            continue
        try:
            score = float(cvss.get("score", 0))
        except (TypeError, ValueError):
            continue
        if score >= 7:
            vulnerabilities.append({
                "cve": source.get("id", record.get("id", "Неизвестный CVE")),
                "title": source.get("title", "Описание отсутствует"),
                "cvss": score
            })
    vulnerabilities.sort(key=lambda item: item["cvss"], reverse=True)
    print(f"Найдено уязвимостей с CVSS от 7: {len(vulnerabilities)}")
    return vulnerabilities


def respond_to_threats(ip_analysis, dns_analysis, vulnerabilities):
    threats = []
    for _, row in ip_analysis.iterrows():
        if row["risk_score"] >= risk_threshold:
            action = "Имитация блокировки IP"
        elif row["critical_events"] > 0:
            action = "Уведомление о критической уязвимости"
        elif row["risk_score"] >= 10:
            action = "Предупреждение"
        else:
            action = "Логирование"
        threats.append({
            "type": "Сетевая угроза",
            "ip": row["ip"],
            "risk_score": int(row["risk_score"]),
            "events": int(row["events"]),
            "action": action
        })
    for _, row in dns_analysis.iterrows():
        if row["suspicious"]:
            threats.append({
                "type": "Подозрительная DNS-активность",
                "ip": row["ip"],
                "dns_requests": int(row["dns_requests"]),
                "unique_domains": int(row["unique_domains"]),
                "action": "Предупреждение"
            })
    for vulnerability in vulnerabilities:
        threats.append({
            "type": "Уязвимость",
            "cve": vulnerability["cve"],
            "cvss": vulnerability["cvss"],
            "action": "Уведомление о высокой уязвимости"
        })
    return threats

def print_threats(threats):
    print()
    print("Результаты анализа и реагирования:")
    if not threats:
        print("Угроз не обнаружено.")
        return
    for threat in threats:
        if threat["type"] == "Сетевая угроза":
            print(
                f"IP: {threat['ip']} | Риск: {threat['risk_score']} | "
                f"События: {threat['events']} | {threat['action']}"
            )
        elif threat["type"] == "Подозрительная DNS-активность":
            print(
                f"IP: {threat['ip']} | DNS-запросы: {threat['dns_requests']} | "
                f"Уникальные домены: {threat['unique_domains']} | "
                f"{threat['action']}"
            )
        else:
            print(
                f"CVE: {threat['cve']} | CVSS: {threat['cvss']} | "
                f"{threat['action']}"
            )

def send_telegram_notification(threats):
    if not threats:
        return
    token = os.getenv("telegram_token")
    chat_id = os.getenv("chat_id")
    if not token or not chat_id:
        print("Настройки Telegram не найдены в файле .env.")
        return
    message = [
        "Обнаружены угрозы!",
        "",
        f"Всего записей: {len(threats)}",
        ""
    ]
    for threat in threats:
        if threat["type"] == "Сетевая угроза":
            message.append(
                f"Сетевая угроза: {threat['ip']}\n"
                f"Риск: {threat['risk_score']}\n"
                f"События: {threat['events']}\n"
                f"Действие: {threat['action']}"
            )
        elif threat["type"] == "Подозрительная DNS-активность":
            message.append(
                f"Подозрительная DNS-активность: {threat['ip']}\n"
                f"DNS-запросы: {threat['dns_requests']}\n"
                f"Уникальные домены: {threat['unique_domains']}\n"
                f"Действие: {threat['action']}"
            )
        else:
            message.append(
                f"Уязвимость: {threat['cve']}\n"
                f"CVSS: {threat['cvss']}\n"
                f"Действие: {threat['action']}"
            )
        message.append("")
    text = "\n".join(message)
    if len(text) > 4000:
        text = text[:3950] + "\n\nСообщение сокращено."
    url = f"https://api.telegram.org/bot{token}/sendMessage"
    try:
        response = requests.post(
            url,
            json={"chat_id": chat_id.strip(), "text": text},
            timeout=15
        )
        response.raise_for_status()
        if not response.json().get("ok"):
            print("Telegram не подтвердил отправку уведомления.")
    except requests.RequestException as error:
        print(f"Ошибка отправки уведомления в Telegram: {error}")
    except ValueError:
        print("Не удалось обработать ответ Telegram.")

def create_report(ip_analysis, dns_analysis, vulnerabilities, threats):
    report = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "ip_analysis": ip_analysis.to_dict(orient="records"),
        "dns_analysis": dns_analysis.to_dict(orient="records"),
        "vulnerabilities": vulnerabilities,
        "threats": threats
    }
    with open(report_file, "w", encoding="utf-8") as file:
        json.dump(
            report,
            file,
            ensure_ascii=False,
            indent=4,
            allow_nan=False
        )
    print(f"Отчёт сохранён: {report_file}")

def create_chart(ip_analysis, dns_analysis):
    chart_data = {}
    for _, row in ip_analysis.iterrows():
        chart_data[row["ip"]] = int(row["events"])
    for _, row in dns_analysis.iterrows():
        ip = row["ip"]
        chart_data[ip] = chart_data.get(ip, 0) + int(row["dns_requests"])
    if not chart_data:
        print("Нет данных для построения графика.")
        return
    chart_df = pd.DataFrame(
        list(chart_data.items()),
        columns=["ip", "total_events"]
    )
    chart_df = chart_df.sort_values("total_events", ascending=False)
    plt.figure(figsize=(10, 6))
    plt.bar(chart_df["ip"], chart_df["total_events"])
    plt.title("Общее количество событий безопасности и DNS-запросов по IP")
    plt.xlabel("IP-адрес")
    plt.ylabel("Количество событий и запросов")
    plt.tight_layout()
    plt.savefig(chart_file, dpi=300)
    plt.close()
    print(f"График сохранён: {chart_file}")

def main():
        api_key = load_configuration()
        logs = load_logs()
        ip_analysis, dns_analysis = analyze_logs(logs)
        vulnerability_records = get_vulnerabilities(api_key)
        vulnerabilities = analyze_vulnerabilities(vulnerability_records)
        threats = respond_to_threats(
            ip_analysis,
            dns_analysis,
            vulnerabilities
        )
        print_threats(threats)
        send_telegram_notification(threats)
        create_report(
            ip_analysis,
            dns_analysis,
            vulnerabilities,
            threats
        )
        create_chart(ip_analysis, dns_analysis)

if __name__ == "__main__":
    main()