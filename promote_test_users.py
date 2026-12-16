
from app.database.connection import SessionLocal
from app.database.models import User, RoleEnum

roles_to_assign = {
    "admin_test": RoleEnum.ADMIN,
    "editor_test": RoleEnum.EDITOR,
    "viewer_test": RoleEnum.VIEWER,
}

db = SessionLocal()

try:
    users = {}

    # Verify that all accounts exist before modifying anything.
    for username in roles_to_assign:
        user = db.query(User).filter(
            User.username == username
        ).first()

        if user is None:
            raise ValueError(
                f"Account not found: {username}. Register it first."
            )

        users[username] = user

    # Assign the test roles.
    for username, role in roles_to_assign.items():
        users[username].role = role

    db.commit()

    print("\nTest accounts updated successfully:")
    for username, role in roles_to_assign.items():
        print(f"{username}: {role.value}")

except Exception as error:
    db.rollback()
    print(f"ERROR: {error}")

finally:
    db.close()
