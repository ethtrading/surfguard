import subprocess
import time
import socket

def manage_wg(action, config_path):
    """Brings the interface up or down."""
    try:
        subprocess.run(["sudo", "wg-quick", action, config_path], 
                       capture_output=True, check=True)
        return True
    except subprocess.CalledProcessError as e:
        print(f"Failed to {action} VPN: {e.stderr.decode()}")
        return False

def test_handshake(interface="wg-test"):
    """Checks if a handshake actually occurred."""
    try:
        output = subprocess.check_output(["sudo", "wg", "show", interface, "latest-handshakes"], text=True)
        timestamp = int(output.strip().split()[-1])
        if timestamp > 0:
            # Check if it happened in the last 10 seconds
            if (time.time() - timestamp) < 10:
                return True
        return False
    except:
        return False

def run_test(config_file, target_ip="10.14.0.1"):
    # 1. Bring up VPN (Limited to its own routing table)
    if not manage_wg("up", config_file):
        return

    try:
        print("[*] VPN Interface is up (Main internet is unaffected).")
        
        # 2. Send a "Handshake Trigger" packet
        # We try to connect to the Internal VPN Gateway IP
        print(f"[*] Probing tunnel gateway {target_ip}...")
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(2)
        try:
            sock.connect((target_ip, 80)) # Port doesn't matter, just need to send a packet
        except:
            pass
        finally:
            sock.close()

        # 3. Verify
        time.sleep(1)
        if test_handshake("wg-test"):
            print("✅ SUCCESS: Handshake confirmed. The endpoint is working!")
        else:
            print("❌ FAILURE: No handshake received. Endpoint might be wrong.")

    finally:
        # 4. Always bring it down to clean up
        manage_wg("down", config_file)

if __name__ == "__main__":
    # Ensure your .conf file has Table = 1234 in the [Interface] section!
    run_test("./wg-test.conf")
