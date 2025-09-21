import eel
import os
import base64
import sys
import tempfile
import atexit
import subprocess
import time
from tkinter import Tk, filedialog

from Crypto.Protocol.KDF import PBKDF2
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

# --- LOGIC for temporary file cleanup ---
temp_files_to_clean = set()
def cleanup_temp_files():
    for file_path in temp_files_to_clean:
        try:
            if os.path.exists(file_path):
                os.remove(file_path)
                dir_path = os.path.dirname(file_path)
                if not os.listdir(dir_path):
                    os.rmdir(dir_path)
        except OSError: pass
atexit.register(cleanup_temp_files)

eel.init('web')

@eel.expose
def select_file():
    root = Tk()
    root.withdraw()
    root.attributes('-topmost', True)
    return filedialog.askopenfilename(parent=root)

@eel.expose
def select_save_location(original_path, is_encrypting=True):
    root = Tk()
    root.withdraw()
    root.attributes('-topmost', True)
    if is_encrypting:
        default_name = os.path.basename(original_path) + ".locked"
    else:
        base, ext = os.path.splitext(os.path.basename(original_path))
        default_name = base if ext == ".locked" else os.path.basename(original_path) + ".unlocked"
    return filedialog.asksaveasfilename(parent=root, initialfile=default_name)

@eel.expose
def process_file(mode, input_path, output_path, main_password, view_password=""):
    start_time = time.time()
    if mode == 'encrypt':
        result = encrypt_file(input_path, output_path, main_password, view_password)
    elif mode == 'decrypt':
        result = decrypt_file(input_path, output_path, main_password)
    else:
        return {"status": "error", "message": "Invalid operation mode."}
    end_time = time.time()
    duration = end_time - start_time
    if result.get('status') == 'success':
        result['duration'] = f"{duration:.4f}"
    return result

def encrypt_file(input_path, output_path, main_password, view_password):
    try:
        file_key = get_random_bytes(32)
        with open(input_path, 'rb') as f_in:
            file_data = f_in.read()
        file_cipher = AES.new(file_key, AES.MODE_GCM)
        encrypted_data, file_tag = file_cipher.encrypt_and_digest(file_data)
        salt_main = get_random_bytes(16)
        key_main = PBKDF2(main_password.encode('utf-8'), salt_main, dkLen=32, count=1000000)
        cipher_main = AES.new(key_main, AES.MODE_GCM)
        encrypted_key_main, tag_main = cipher_main.encrypt_and_digest(file_key)
        with open(output_path, 'wb') as f_out:
            if view_password:
                salt_view = get_random_bytes(16)
                key_view = PBKDF2(view_password.encode('utf-8'), salt_view, dkLen=32, count=1000000)
                cipher_view = AES.new(key_view, AES.MODE_GCM)
                encrypted_key_view, tag_view = cipher_view.encrypt_and_digest(file_key)
                f_out.write(b'CGv2') 
                f_out.write(salt_main)
                f_out.write(cipher_main.nonce)
                f_out.write(tag_main)
                f_out.write(encrypted_key_main)
                f_out.write(salt_view)
                f_out.write(cipher_view.nonce)
                f_out.write(tag_view)
                f_out.write(encrypted_key_view)
            else:
                f_out.write(salt_main)
                f_out.write(cipher_main.nonce)
                f_out.write(tag_main)
                f_out.write(encrypted_key_main)
            f_out.write(file_cipher.nonce)
            f_out.write(file_tag)
            f_out.write(encrypted_data)
        return {"status": "success", "message": f"File successfully encrypted to {os.path.basename(output_path)}"}
    except Exception as e:
        return {"status": "error", "message": f"An error occurred: {str(e)}"}

def decrypt_file(input_path, output_path, password, permission_level='full'):
    try:
        with open(input_path, 'rb') as f_in:
            magic_number = f_in.read(4)
            is_v2 = magic_number == b'CGv2'
            if is_v2:
                salt_main, nonce_main, tag_main, encrypted_key_main = [f_in.read(s) for s in [16,16,16,32]]
                salt_view, nonce_view, tag_view, encrypted_key_view = [f_in.read(s) for s in [16,16,16,32]]
            else:
                f_in.seek(0)
                salt_main, nonce_main, tag_main, encrypted_key_main = [f_in.read(s) for s in [16,16,16,32]]
            file_nonce, file_tag, encrypted_data = f_in.read(16), f_in.read(16), f_in.read()
        file_key, user_permission = None, None
        try:
            key_main = PBKDF2(password.encode('utf-8'), salt_main, dkLen=32, count=1000000)
            cipher_main = AES.new(key_main, AES.MODE_GCM, nonce=nonce_main)
            file_key = cipher_main.decrypt_and_verify(encrypted_key_main, tag_main)
            user_permission = 'full'
        except (ValueError, KeyError):
            if is_v2:
                try:
                    key_view = PBKDF2(password.encode('utf-8'), salt_view, dkLen=32, count=1000000)
                    cipher_view = AES.new(key_view, AES.MODE_GCM, nonce=nonce_view)
                    file_key = cipher_view.decrypt_and_verify(encrypted_key_view, tag_view)
                    user_permission = 'view'
                except (ValueError, KeyError): pass
        if file_key is None: raise ValueError("Decryption failed. Incorrect password or corrupted file.")
        if permission_level == 'full' and user_permission != 'full': raise PermissionError("This password only grants view-only access.")
        file_cipher = AES.new(file_key, AES.MODE_GCM, nonce=file_nonce)
        decrypted_data = file_cipher.decrypt_and_verify(encrypted_data, file_tag)
        with open(output_path, 'wb') as f_out: f_out.write(decrypted_data)
        return {"status": "success", "message": f"File successfully decrypted to {os.path.basename(output_path)}"}
    except (ValueError, KeyError, PermissionError) as e:
        return {"status": "error", "message": str(e)}
    except Exception as e:
        return {"status": "error", "message": f"An unexpected error occurred: {str(e)}"}

@eel.expose
def secure_view_file(input_path, password):
    try:
        temp_dir, original_filename = tempfile.mkdtemp(), os.path.basename(input_path).replace('.locked', '')
        temp_file_path = os.path.join(temp_dir, original_filename)
        start_time = time.time()
        result = decrypt_file(input_path, temp_file_path, password, permission_level='view')
        end_time = time.time()
        duration = end_time - start_time
        if result.get('status') == 'success':
            temp_files_to_clean.add(temp_file_path)
            if sys.platform == "win32": os.startfile(temp_file_path)
            else: subprocess.call(["open" if sys.platform == "darwin" else "xdg-open", temp_file_path])
            result['duration'] = f"{duration:.4f}"
            result['message'] = f"'{original_filename}' is open in a temporary session."
            return result
        else:
            os.rmdir(temp_dir)
            return result
    except Exception as e:
        return {"status": "error", "message": str(e)}

@eel.expose
def process_text(mode, text, password):
    if not all([mode, text, password]):
        return {"status": "error", "message": "Missing text or password."}
    try:
        if mode == 'encrypt': return encrypt_text(text, password)
        elif mode == 'decrypt': return decrypt_text(text, password)
    except Exception as e:
        return {"status": "error", "message": str(e)}

def encrypt_text(text, password):
    salt = get_random_bytes(16)
    password_key = PBKDF2(password.encode('utf-8'), salt, dkLen=32, count=1000000)
    cipher = AES.new(password_key, AES.MODE_GCM)
    encrypted_data, tag = cipher.encrypt_and_digest(text.encode('utf-8'))
    combined = salt + cipher.nonce + tag + encrypted_data
    encoded_text = base64.b64encode(combined).decode('utf-8')
    return {"status": "success", "text": encoded_text}

def decrypt_text(encoded_text, password):
    try:
        combined = base64.b64decode(encoded_text)
        salt, nonce, tag, ciphertext = combined[:16], combined[16:32], combined[32:48], combined[48:]
        password_key = PBKDF2(password.encode('utf-8'), salt, dkLen=32, count=1000000)
        cipher = AES.new(password_key, AES.MODE_GCM, nonce=nonce)
        decrypted_data = cipher.decrypt_and_verify(ciphertext, tag).decode('utf-8')
        return {"status": "success", "text": decrypted_data}
    except:
        return {"status": "error", "message": "Decryption failed. Incorrect password or invalid data."}

if __name__ == "__main__":
    eel.start('index.html', size=(600, 800))