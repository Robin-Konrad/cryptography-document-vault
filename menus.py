"""Terminal menus and navigation for the Secure Document Vault."""

from auth import login, register
from crypto import decrypt_document, encrypt_document
from transfers import send_document, receive_document
from storage import list_documents
import sys

def print_menu(options, title="Menu", input_text="Select an option: "):
    """Print a menu with options and return the choice as a string."""
    print(f"\n{title}")
    for i, option in enumerate(options, start=1):
        print(f"[{i}] {option}")
    print(f"[{len(options) + 1}] Exit")
    return input(input_text).strip()

def user_menu(session):
    """Display the actions available to a logged-in user."""
    options = [
    "Upload and encrypt a document",
    "List my documents",
    "Download and decrypt a document",
    "Send a document",
    "Received documents",
    "Logout",
]

    while True:
        choice = print_menu(
            options,
            title=f"SECURE DOCUMENT VAULT — Logged in as {session.username}. (Check 'Received documents' to view any incoming transferred documents.)\n----------------------------------------------",
            input_text="Choose an option: ",
        )

        if choice == "1":
            encrypt_document(session)
        elif choice == "2":
            list_documents(session.username) #session.username we should use
        elif choice == "3":
            decrypt_document(session)
        elif choice == "4":
            send_document(session)
        elif choice == "5":
            receive_document(session)
        elif choice == "6":
            print("Logged out.")
            return
        elif choice == "7":
            print("Goodbye!")
            sys.exit()
        else:
            print("Please choose a valid option.")


def main_menu():
    """Display the application's main menu."""
    options = ["Register", "Login"]

    while True:
        choice = print_menu(
            options,
            title="SECURE DOCUMENT VAULT",
            input_text="Choose an option: ",
        )

        if choice == "1":
            register()
        elif choice == "2":
            session = login()
            if session is not None:
                user_menu(session)
        elif choice == str(len(options) + 1):
            print("Goodbye!")
            sys.exit()
        else:
            print("Please choose a valid option.")
