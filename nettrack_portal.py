#!/usr/bin/env python3
import os
import sys
import time
import sqlite3
import subprocess
import signal

DB_PATH = "/var/lib/nettrack/nettrack.db"
PORT = 6054
SERVER_IP = "192.168.1.100"

cached_domain_ips = {} # { domain: set(ips) }

def domain_resolver_loop():
    global cached_domain_ips
    import socket
    while True:
        try:
            conn = sqlite3.connect(DB_PATH)
            cursor = conn.cursor()
            cursor.execute("SELECT DISTINCT value FROM user_rules WHERE rule_type IN ('domain_whitelist', 'domain_blacklist');")
            domains = [r[0] for r in cursor.fetchall()]
            conn.close()
            
            new_cache = {}
            for domain in domains:
                ips = set()
                try:
                    addr_info = socket.getaddrinfo(domain, None, socket.AF_INET)
                    for item in addr_info:
                        ips.add(item[4][0])
                except Exception:
                    if domain in cached_domain_ips:
                        ips = cached_domain_ips[domain]
                new_cache[domain] = ips
            cached_domain_ips = new_cache
        except Exception as e:
            print(f"[portal] Error in domain resolver: {e}", flush=True)
        time.sleep(60)

def get_primary_interface():
    try:
        res = subprocess.run("ip -o -4 route show default", shell=True, capture_output=True, text=True)
        parts = res.stdout.split()
        if "dev" in parts:
            return parts[parts.index("dev") + 1]
    except Exception:
        pass
    return "eno1"

IFACE = get_primary_interface()

def run_cmd(cmd):
    try:
        subprocess.run(cmd, shell=True, check=True, capture_output=True)
        return True
    except Exception as e:
        return False

def get_bypass_portal_setting():
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute("SELECT value FROM settings WHERE key = 'bypass_portal';")
        row = cursor.fetchone()
        conn.close()
        return row and row[0] == 'true'
    except Exception:
        return False

def init_firewall():
    print(f"[portal] Initializing Captive Portal firewall on {IFACE}...", flush=True)
    
    # Clean up custom chains
    run_cmd("iptables -F NETTRACK-PORTAL 2>/dev/null")
    run_cmd("iptables -F NETTRACK-PORTAL-ALLOW 2>/dev/null")
    run_cmd("iptables -t nat -F NETTRACK-PORTAL-NAT 2>/dev/null")
    
    run_cmd(f"iptables -D FORWARD -i {IFACE} -j NETTRACK-PORTAL 2>/dev/null")
    run_cmd("iptables -D FORWARD -j NETTRACK-PORTAL 2>/dev/null")
    run_cmd("iptables -t nat -D PREROUTING -j NETTRACK-PORTAL-NAT 2>/dev/null")
    
    run_cmd("iptables -X NETTRACK-PORTAL-ALLOW 2>/dev/null")
    run_cmd("iptables -X NETTRACK-PORTAL 2>/dev/null")
    run_cmd("iptables -t nat -X NETTRACK-PORTAL-NAT 2>/dev/null")
    
    # Create custom chains
    run_cmd("iptables -N NETTRACK-PORTAL")
    run_cmd("iptables -N NETTRACK-PORTAL-ALLOW")
    run_cmd("iptables -t nat -N NETTRACK-PORTAL-NAT")
    
    # Link chains
    run_cmd("iptables -A NETTRACK-PORTAL -j NETTRACK-PORTAL-ALLOW")
    run_cmd("iptables -I FORWARD 1 -s 192.168.1.0/24 -j NETTRACK-PORTAL")
    run_cmd("iptables -I FORWARD 1 -d 192.168.1.0/24 -j NETTRACK-PORTAL")
    run_cmd("iptables -t nat -I PREROUTING 1 -j NETTRACK-PORTAL-NAT")
    
    # Input rules for DNS and Web
    run_cmd("iptables -D INPUT -p tcp --dport 6054 -j ACCEPT 2>/dev/null")
    run_cmd("iptables -I INPUT 1 -p tcp --dport 6054 -j ACCEPT")
    
    # Allow returning DNS replies to unregistered clients
    run_cmd("iptables -A NETTRACK-PORTAL -p udp --sport 53 -j ACCEPT")
    run_cmd("iptables -A NETTRACK-PORTAL -p tcp --sport 53 -j ACCEPT")
    
    # Allow DNS forwarding
    run_cmd("iptables -A NETTRACK-PORTAL -p udp --dport 53 -j ACCEPT")
    run_cmd("iptables -A NETTRACK-PORTAL -p tcp --dport 53 -j ACCEPT")
    
    # Allow DHCP forwarding (essential when clients send unicast renewals through the gateway)
    run_cmd("iptables -A NETTRACK-PORTAL -p udp --dport 67:68 -j ACCEPT")
    run_cmd("iptables -A NETTRACK-PORTAL -p udp --sport 67:68 -j ACCEPT")
    
    # Allow local server portal page access
    run_cmd(f"iptables -A NETTRACK-PORTAL -d {SERVER_IP} -p tcp --dport {PORT} -j ACCEPT")
    
    # Block or allow other internet forwarding
    if get_bypass_portal_setting():
        run_cmd("iptables -A NETTRACK-PORTAL -j ACCEPT")
    else:
        run_cmd("iptables -A NETTRACK-PORTAL -j DROP")

last_allowed_ips = set()

def get_billing_cycle_day():
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute("SELECT value FROM settings WHERE key = 'billing_cycle_day';")
        row = cursor.fetchone()
        conn.close()
        if row and row[0]:
            return int(row[0])
    except Exception:
        pass
    return 28

def get_local_midnight_in_utc():
    import datetime
    now_local = datetime.datetime.now()
    if now_local.tzinfo is not None:
        local_midnight = now_local.replace(hour=0, minute=0, second=0, microsecond=0)
        utc_midnight = local_midnight.astimezone(datetime.timezone.utc)
    else:
        local_midnight = now_local.replace(hour=0, minute=0, second=0, microsecond=0)
        local_midnight_tz = local_midnight.astimezone()
        utc_midnight = local_midnight_tz.astimezone(datetime.timezone.utc)
    return utc_midnight.strftime('%Y-%m-%d %H:%M:%S')

def get_billing_start():
    import datetime
    cycle_day = get_billing_cycle_day()
    
    # Get current local date
    now_local = datetime.datetime.now()
    today = now_local.date()
    
    def get_last_day_of_month(year, month):
        if month == 12:
            return 31
        return (datetime.date(year, month + 1, 1) - datetime.timedelta(days=1)).day
        
    def get_valid_day(year, month, target_day):
        last_day = get_last_day_of_month(year, month)
        return min(target_day, last_day)

    current_threshold_day = get_valid_day(today.year, today.month, cycle_day)
    
    if today.day >= current_threshold_day:
        start_date = today.replace(day=current_threshold_day)
    else:
        if today.month == 1:
            prev_year = today.year - 1
            prev_month = 12
        else:
            prev_year = today.year
            prev_month = today.month - 1
        prev_threshold_day = get_valid_day(prev_year, prev_month, cycle_day)
        start_date = datetime.date(prev_year, prev_month, prev_threshold_day)
        
    local_start_dt = datetime.datetime.combine(start_date, datetime.time.min)
    if now_local.tzinfo is not None:
        local_start_dt = local_start_dt.replace(tzinfo=now_local.tzinfo)
        utc_start_dt = local_start_dt.astimezone(datetime.timezone.utc)
    else:
        local_start_dt_tz = local_start_dt.astimezone()
        utc_start_dt = local_start_dt_tz.astimezone(datetime.timezone.utc)
        
    return utc_start_dt.strftime('%Y-%m-%d %H:%M:%S')

def get_effective_user_limits():
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        
        # Fetch global pool
        cursor.execute("SELECT value FROM settings WHERE key = 'global_pool_bytes';")
        row = cursor.fetchone()
        global_pool = int(row[0]) if row else 1073741824000
        
        # Fetch all users with their group default limits, custom limits, and addons
        cursor.execute("""
            SELECT 
                u.username,
                ug.monthly_limit_bytes AS group_monthly,
                u.monthly_limit_bytes AS custom_monthly,
                COALESCE((SELECT SUM(addon_bytes) FROM user_addons WHERE username = u.username), 0) AS addons
            FROM users u
            LEFT JOIN user_groups ug ON u.group_id = ug.id;
        """)
        users_data = cursor.fetchall()
        conn.close()
        
        specific_users = {}
        default_users = {}
        total_specific = 0
        total_default_original = 0
        sum_group_defaults = 0
        
        for username, group_monthly, custom_monthly, addons in users_data:
            group_monthly = group_monthly or 0
            if custom_monthly is not None:
                specific_users[username] = (custom_monthly, addons)
                total_specific += custom_monthly + addons
            else:
                default_users[username] = (group_monthly, addons)
                total_default_original += group_monthly + addons
                sum_group_defaults += group_monthly
                
        total_allocated = total_specific + total_default_original
        effective_limits = {}
        
        if total_allocated > global_pool:
            # Redistribute remaining pool to default users relatively
            remaining_pool = max(global_pool - total_specific, 0)
            
            for username, (custom_monthly, addons) in specific_users.items():
                effective_limits[username] = custom_monthly + addons
                
            for username, (group_monthly, addons) in default_users.items():
                if sum_group_defaults > 0:
                    share = (group_monthly / sum_group_defaults) * remaining_pool
                else:
                    share = 0
                effective_limits[username] = int(share) + addons
        else:
            for username, group_monthly, custom_monthly, addons in users_data:
                base = custom_monthly if custom_monthly is not None else (group_monthly or 0)
                effective_limits[username] = base + addons
                
        return effective_limits
    except Exception as e:
        print(f"[portal] Error calculating effective limits: {e}")
        return {}

force_sync_flag = False

def update_allowed_ips():
    global last_allowed_ips, force_sync_flag
    import datetime
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        
        # Clean up expired warning bypasses (older than 24 hours)
        cursor.execute("DELETE FROM quota_bypasses WHERE bypassed_at < datetime('now', '-1 day');")
        conn.commit()
        
        # Load aliases
        cursor.execute("SELECT alias_username, primary_username FROM user_aliases;")
        aliases_map = {row[0]: row[1] for row in cursor.fetchall()}
        
        def resolve(uname):
            visited = set()
            while uname in aliases_map and uname not in visited:
                visited.add(uname)
                uname = aliases_map[uname]
            return uname

        # Load users
        cursor.execute("SELECT username, group_id, daily_limit_bytes, monthly_limit_bytes FROM users;")
        users_info = {row[0]: {'group_id': row[1], 'daily_limit': row[2], 'monthly_limit': row[3]} for row in cursor.fetchall()}

        # Load groups
        cursor.execute("SELECT id, daily_limit_bytes, monthly_limit_bytes FROM user_groups;")
        groups_info = {row[0]: {'daily_limit': row[1], 'monthly_limit': row[2]} for row in cursor.fetchall()}

        # Load user rules
        cursor.execute("SELECT username, rule_type, value FROM user_rules;")
        user_rules_map = {}
        for uname, rtype, val in cursor.fetchall():
            p_uname = resolve(uname)
            if p_uname not in user_rules_map:
                user_rules_map[p_uname] = []
            user_rules_map[p_uname].append((rtype, val))

        # Load addons
        cursor.execute("SELECT username, SUM(addon_bytes) FROM user_addons GROUP BY username;")
        user_addons = {}
        for uname, addons in cursor.fetchall():
            p_uname = resolve(uname)
            user_addons[p_uname] = user_addons.get(p_uname, 0) + addons

        today_start = get_local_midnight_in_utc()
        month_start = get_billing_start()

        # Load bypasses
        cursor.execute("SELECT LOWER(mac_address) FROM quota_bypasses;")
        bypassed_macs = {row[0] for row in cursor.fetchall()}

        # Load device daily usage grouped by username
        cursor.execute("""
            SELECT rd.username, SUM(du.sent_bytes + du.received_bytes)
            FROM device_usage du
            JOIN registered_devices rd ON LOWER(du.mac_address) = LOWER(rd.mac_address)
            WHERE du.timestamp >= ?
            GROUP BY rd.username;
        """, (today_start,))
        user_daily_usage = {}
        for uname, bytes_used in cursor.fetchall():
            p_uname = resolve(uname)
            user_daily_usage[p_uname] = user_daily_usage.get(p_uname, 0) + bytes_used

        # Load device monthly usage grouped by username
        cursor.execute("""
            SELECT rd.username, SUM(du.sent_bytes + du.received_bytes)
            FROM device_usage du
            JOIN registered_devices rd ON LOWER(du.mac_address) = LOWER(rd.mac_address)
            WHERE du.timestamp >= ?
            GROUP BY rd.username;
        """, (month_start,))
        user_monthly_usage = {}
        for uname, bytes_used in cursor.fetchall():
            p_uname = resolve(uname)
            user_monthly_usage[p_uname] = user_monthly_usage.get(p_uname, 0) + bytes_used

        # Calculate group-level usage
        group_daily_usage = {}
        for p_uname, bytes_used in user_daily_usage.items():
            uinfo = users_info.get(p_uname, {})
            gid = uinfo.get('group_id')
            if gid is not None:
                group_daily_usage[gid] = group_daily_usage.get(gid, 0) + bytes_used

        group_monthly_usage = {}
        for p_uname, bytes_used in user_monthly_usage.items():
            uinfo = users_info.get(p_uname, {})
            gid = uinfo.get('group_id')
            if gid is not None:
                group_monthly_usage[gid] = group_monthly_usage.get(gid, 0) + bytes_used

        # Load registered devices
        cursor.execute("SELECT ip_address, mac_address, username FROM registered_devices;")
        devices = cursor.fetchall()
        conn.close()

    except Exception as e:
        print(f"[portal] DB read error: {e}", file=sys.stderr, flush=True)
        return

    current_ips = set()
    devices_status = []
    
    for ip, mac, username in devices:
        p_uname = resolve(username)
        if p_uname and p_uname.lower() == "ghassan":
            current_ips.add(ip)
            devices_status.append((ip, mac, p_uname, True, True))
            continue
            
        uinfo = users_info.get(p_uname)
        if not uinfo:
            current_ips.add(ip)
            devices_status.append((ip, mac, p_uname, True, True))
            continue
            
        gid = uinfo['group_id']
        user_d_limit = uinfo['daily_limit']
        user_m_limit = uinfo['monthly_limit']
        
        ginfo = groups_info.get(gid) if gid is not None else None
        group_d_limit = ginfo['daily_limit'] if ginfo else None
        group_m_limit = ginfo['monthly_limit'] if ginfo else None
        
        user_d_used = user_daily_usage.get(p_uname, 0)
        user_m_used = user_monthly_usage.get(p_uname, 0)
        
        warning_bypassed = mac.lower().strip() in bypassed_macs
        
        daily_ok = True
        if user_d_limit is not None and user_d_limit > 0:
            if user_d_used >= user_d_limit:
                daily_ok = False
            elif user_d_used >= user_d_limit * 0.8:
                daily_ok = warning_bypassed
        elif group_d_limit is not None and group_d_limit > 0:
            g_used = group_daily_usage.get(gid, 0)
            if g_used >= group_d_limit:
                daily_ok = False
            elif g_used >= group_d_limit * 0.8:
                daily_ok = warning_bypassed
                
        monthly_ok = True
        if user_m_limit is not None and user_m_limit > 0:
            u_addons = user_addons.get(p_uname, 0)
            user_m_limit_with_addons = user_m_limit + u_addons
            if user_m_used >= user_m_limit_with_addons:
                monthly_ok = False
            elif user_m_used >= user_m_limit_with_addons * 0.8:
                monthly_ok = warning_bypassed
        elif group_m_limit is not None and group_m_limit > 0:
            g_used = group_monthly_usage.get(gid, 0)
            if g_used >= group_m_limit:
                monthly_ok = False
            elif g_used >= group_m_limit * 0.8:
                monthly_ok = warning_bypassed
                
        if daily_ok and monthly_ok:
            current_ips.add(ip)
        devices_status.append((ip, mac, p_uname, daily_ok, monthly_ok))

    if current_ips == last_allowed_ips and not force_sync_flag:
        return

    force_sync_flag = False
    print(f"[portal] Syncing firewall rules. Allowed IPs: {current_ips}", flush=True)
    
    # Clean Allow and NAT-redirect chains
    run_cmd("iptables -F NETTRACK-PORTAL-ALLOW 2>/dev/null")
    run_cmd("iptables -t nat -F NETTRACK-PORTAL-NAT 2>/dev/null")
    
    # Re-apply allow rules with user-level whitelists/blacklists
    for ip, mac, p_uname, daily_ok, monthly_ok in devices_status:
        if not (daily_ok and monthly_ok):
            continue
            
        rules = user_rules_map.get(p_uname, [])
        domain_whitelists = [r[1] for r in rules if r[0] == 'domain_whitelist']
        domain_blacklists = [r[1] for r in rules if r[0] == 'domain_blacklist']
        port_whitelists = [r[1] for r in rules if r[0] == 'port_whitelist']
        port_blacklists = [r[1] for r in rules if r[0] == 'port_blacklist']
        
        has_rules = (domain_whitelists or domain_blacklists or port_whitelists or port_blacklists)
        
        if not has_rules:
            run_cmd(f"iptables -A NETTRACK-PORTAL-ALLOW -s {ip} -j ACCEPT")
            run_cmd(f"iptables -A NETTRACK-PORTAL-ALLOW -d {ip} -j ACCEPT")
            run_cmd(f"iptables -t nat -A NETTRACK-PORTAL-NAT -s {ip} -j RETURN")
        else:
            # Allow DNS (port 53)
            run_cmd(f"iptables -A NETTRACK-PORTAL-ALLOW -s {ip} -p udp --dport 53 -j ACCEPT")
            run_cmd(f"iptables -A NETTRACK-PORTAL-ALLOW -d {ip} -p udp --sport 53 -j ACCEPT")
            run_cmd(f"iptables -A NETTRACK-PORTAL-ALLOW -s {ip} -p tcp --dport 53 -j ACCEPT")
            run_cmd(f"iptables -A NETTRACK-PORTAL-ALLOW -d {ip} -p tcp --sport 53 -j ACCEPT")
            
            # Allow Portal Page
            run_cmd(f"iptables -A NETTRACK-PORTAL-ALLOW -s {ip} -d {SERVER_IP} -p tcp --dport {PORT} -j ACCEPT")
            run_cmd(f"iptables -A NETTRACK-PORTAL-ALLOW -d {ip} -s {SERVER_IP} -p tcp --sport {PORT} -j ACCEPT")
            
            # Allow DHCP
            run_cmd(f"iptables -A NETTRACK-PORTAL-ALLOW -s {ip} -p udp --sport 68 --dport 67 -j ACCEPT")
            run_cmd(f"iptables -A NETTRACK-PORTAL-ALLOW -d {ip} -p udp --sport 67 --dport 68 -j ACCEPT")
            
            run_cmd(f"iptables -t nat -A NETTRACK-PORTAL-NAT -s {ip} -j RETURN")
            
            # Apply blacklists
            for port in port_blacklists:
                run_cmd(f"iptables -A NETTRACK-PORTAL-ALLOW -s {ip} -p tcp --dport {port} -j DROP")
                run_cmd(f"iptables -A NETTRACK-PORTAL-ALLOW -d {ip} -p tcp --sport {port} -j DROP")
                run_cmd(f"iptables -A NETTRACK-PORTAL-ALLOW -s {ip} -p udp --dport {port} -j DROP")
                run_cmd(f"iptables -A NETTRACK-PORTAL-ALLOW -d {ip} -p udp --sport {port} -j DROP")
                
            for domain in domain_blacklists:
                dips = cached_domain_ips.get(domain, [])
                for dip in dips:
                    run_cmd(f"iptables -A NETTRACK-PORTAL-ALLOW -s {ip} -d {dip} -j DROP")
                    run_cmd(f"iptables -A NETTRACK-PORTAL-ALLOW -d {ip} -s {dip} -j DROP")
            
            # Apply whitelists
            if domain_whitelists and port_whitelists:
                for domain in domain_whitelists:
                    dips = cached_domain_ips.get(domain, [])
                    for dip in dips:
                        for port in port_whitelists:
                            run_cmd(f"iptables -A NETTRACK-PORTAL-ALLOW -s {ip} -d {dip} -p tcp --dport {port} -j ACCEPT")
                            run_cmd(f"iptables -A NETTRACK-PORTAL-ALLOW -d {ip} -s {dip} -p tcp --sport {port} -j ACCEPT")
                            run_cmd(f"iptables -A NETTRACK-PORTAL-ALLOW -s {ip} -d {dip} -p udp --dport {port} -j ACCEPT")
                            run_cmd(f"iptables -A NETTRACK-PORTAL-ALLOW -d {ip} -s {dip} -p udp --sport {port} -j ACCEPT")
                run_cmd(f"iptables -A NETTRACK-PORTAL-ALLOW -s {ip} -j DROP")
                run_cmd(f"iptables -A NETTRACK-PORTAL-ALLOW -d {ip} -j DROP")
                
            elif domain_whitelists:
                for domain in domain_whitelists:
                    dips = cached_domain_ips.get(domain, [])
                    for dip in dips:
                        run_cmd(f"iptables -A NETTRACK-PORTAL-ALLOW -s {ip} -d {dip} -j ACCEPT")
                        run_cmd(f"iptables -A NETTRACK-PORTAL-ALLOW -d {ip} -s {dip} -j ACCEPT")
                run_cmd(f"iptables -A NETTRACK-PORTAL-ALLOW -s {ip} -j DROP")
                run_cmd(f"iptables -A NETTRACK-PORTAL-ALLOW -d {ip} -j DROP")
                
            elif port_whitelists:
                for port in port_whitelists:
                    run_cmd(f"iptables -A NETTRACK-PORTAL-ALLOW -s {ip} -p tcp --dport {port} -j ACCEPT")
                    run_cmd(f"iptables -A NETTRACK-PORTAL-ALLOW -d {ip} -p tcp --sport {port} -j ACCEPT")
                    run_cmd(f"iptables -A NETTRACK-PORTAL-ALLOW -s {ip} -p udp --dport {port} -j ACCEPT")
                    run_cmd(f"iptables -A NETTRACK-PORTAL-ALLOW -d {ip} -p udp --sport {port} -j ACCEPT")
                run_cmd(f"iptables -A NETTRACK-PORTAL-ALLOW -s {ip} -j DROP")
                run_cmd(f"iptables -A NETTRACK-PORTAL-ALLOW -d {ip} -j DROP")
            else:
                # Only blacklists were present, so allow everything else
                run_cmd(f"iptables -A NETTRACK-PORTAL-ALLOW -s {ip} -j ACCEPT")
                run_cmd(f"iptables -A NETTRACK-PORTAL-ALLOW -d {ip} -j ACCEPT")
                
    # Re-apply redirect HTTP rule for unregistered
    if not get_bypass_portal_setting():
        run_cmd(f"iptables -t nat -A NETTRACK-PORTAL-NAT -d {SERVER_IP} -j RETURN")
        run_cmd(f"iptables -t nat -A NETTRACK-PORTAL-NAT -p tcp --dport 80 -j DNAT --to-destination {SERVER_IP}:{PORT}")

    # Ensure final rule in NETTRACK-PORTAL matches setting
    run_cmd("iptables -D NETTRACK-PORTAL -j ACCEPT 2>/dev/null")
    run_cmd("iptables -D NETTRACK-PORTAL -j DROP 2>/dev/null")
    if get_bypass_portal_setting():
        run_cmd("iptables -A NETTRACK-PORTAL -j ACCEPT")
    else:
        run_cmd("iptables -A NETTRACK-PORTAL -j DROP")
    
    last_allowed_ips = current_ips

def cleanup():
    print("[portal] Cleaning up firewall rules...", flush=True)
    run_cmd("iptables -D INPUT -p tcp --dport 6054 -j ACCEPT 2>/dev/null")
    run_cmd("iptables -D FORWARD -s 192.168.1.0/24 -j NETTRACK-PORTAL 2>/dev/null")
    run_cmd("iptables -D FORWARD -d 192.168.1.0/24 -j NETTRACK-PORTAL 2>/dev/null")
    run_cmd("iptables -t nat -D PREROUTING -j NETTRACK-PORTAL-NAT 2>/dev/null")
    run_cmd("iptables -F NETTRACK-PORTAL 2>/dev/null")
    run_cmd("iptables -F NETTRACK-PORTAL-ALLOW 2>/dev/null")
    run_cmd("iptables -X NETTRACK-PORTAL-ALLOW 2>/dev/null")
    run_cmd("iptables -X NETTRACK-PORTAL 2>/dev/null")
    run_cmd("iptables -t nat -F NETTRACK-PORTAL-NAT 2>/dev/null")
    run_cmd("iptables -t nat -X NETTRACK-PORTAL-NAT 2>/dev/null")

def main():
    if os.getuid() != 0:
        print("[portal] Error: must run as root.", file=sys.stderr)
        sys.exit(1)
        
    # Make sure DB exists
    if not os.path.exists(DB_PATH):
        import init_db
        init_db.init_database()
        
    # Start domain resolver background thread
    import threading
    threading.Thread(target=domain_resolver_loop, daemon=True).start()
        
    init_firewall()
    
    # Register SIGUSR1 handler for immediate updates
    def handle_sigusr1(signum, frame):
        global force_sync_flag
        print("[portal] Received SIGUSR1. Syncing rules immediately...", flush=True)
        force_sync_flag = True
        update_allowed_ips()
        
    signal.signal(signal.SIGUSR1, handle_sigusr1)
    
    try:
        while True:
            update_allowed_ips()
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        cleanup()

if __name__ == "__main__":
    main()
