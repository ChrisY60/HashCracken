import sys
import time
import os

from bruteforce import run_bruteforce
from dictionary import run_dictionary_attack
from rainbow import run_rainbow_attack

ASCII_ART = r"""
   __ __         __   _____             __          
  / // /__ ____ / /  / ___/______ _____/ /_____ ___ 
 / _  / _ `(_-</ _ \/ /__/ __/ _ `/ __/  '_/ -_) _ \
/_//_/\_,_/___/_//_/\___/_/  \_,_/\__/_/\_\\__/_//_/
                                                    
Created by Christian Yankov
"""

MENU = """
Please choose an attack mode (ethical lab use only):

  1) Brute-force attack
  2) Dictionary attack
  3) Mask attack
  4) Rule-based attack
  5) Rainbow-table attack

  q/0) Exit
"""

def clear_screen():
    os.system('cls' if os.name == 'nt' else 'clear')


def pause(msg="Press Enter to return to menu..."):
    input(msg)


def brute_force_mode():
    clear_screen()
    print("== Brute-force attack ==")

    hashfile = input("Enter path to hash file: ").strip()
    hashfile = hashfile.replace('"', '')
    hashfile = hashfile.replace("'", '')

    salt_input = input("Are hashes salted? (y/n): ").strip().lower()
    salt_mode = salt_input == 'y'

    charset_input = input("Enter custom charset or press Enter for default: ").strip()
    if charset_input:
        charset = charset_input
        charset = charset.replace('"', '')
        charset = charset.replace("'", '')
    else:
        charset = None

    while True:
        maxlen_input = input("Enter maximum password length: ").strip()
        if maxlen_input.isdigit() and int(maxlen_input) > 0:
            max_len = int(maxlen_input)
            break
        print("Please enter a valid positive number.")

    print("\nStarting brute-force...\n")

    if charset:
        run_bruteforce(
            hashfile=hashfile,
            salt_mode=salt_mode,
            charset=charset,
            max_len=max_len
        )
    else:
        run_bruteforce(
            hashfile=hashfile,
            salt_mode=salt_mode,
            max_len=max_len
        )

    pause("\nPress Enter to return to main menu...")



def dictionary_mode():
    clear_screen()
    print("== Dictionary Attack Mode ==")

    hashfile = input("Enter path to hash file: ").strip()
    wordlist = input("Enter path to wordlist file: ").strip()

    salt_input = input("Are hashes salted? (y/n): ").strip().lower()
    salt_mode = salt_input in ('y', 'yes', '1')

    clear_screen()
    print("Starting dictionary attack...\n")

    run_dictionary_attack(
        hashfile=hashfile,
        wordlist_file=wordlist,
        salt_mode=salt_mode
    )

    pause("\nPress Enter to return to menu...")



def mask_mode():
    clear_screen()
    print("== Mask attack mode ==")
    print("This is a placeholder for the mask attack implementation.")
    pause()


def rule_based_mode():
    clear_screen()
    print("== Rule-based attack mode ==")
    print("This is a placeholder for the rule-based attack implementation.")
    pause()


def rainbow_table_mode():
    clear_screen()
    print("== Rainbow-table attack mode ==")
    hashfile = input("Enter path to hash file: ").strip().strip('"')
    tablefile = input("Enter path to rainbow table (.tbl): ").strip().strip('"')
    print("\nStarting rainbow-table attack...\n")
    run_rainbow_attack(hashfile=hashfile, tablefile=tablefile)
    pause()


MENU_ACTIONS = {
    '1': brute_force_mode,
    '2': dictionary_mode,
    '3': mask_mode,
    '4': rule_based_mode,
    '5': rainbow_table_mode,
}

def main_loop():
    while True:
        clear_screen()
        print(ASCII_ART)
        print(MENU)
        choice = input("Enter your choice: ").strip()

        if choice == '0' or choice.lower() in ('q', 'quit', 'exit'):
            print("Exiting HashCracken.")
            time.sleep(0.6)
            return 0

        action = MENU_ACTIONS.get(choice)
        if action:
            action()
        else:
            print(f"Invalid choice. Please enter a valid one from the menu.")
            time.sleep(1.2)


if __name__ == "__main__":
    try:
        sys.exit(main_loop())
    except KeyboardInterrupt:
        print("\nInterrupted. Exiting.")
        sys.exit(0)
