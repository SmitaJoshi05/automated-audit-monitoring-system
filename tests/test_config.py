import os
import tempfile
import unittest
from pathlib import Path
from config.environment import load_environment, database_settings
class ConfigTests(unittest.TestCase):
    def test_env_file_scope_and_precedence(self):
        with tempfile.TemporaryDirectory() as root:
            file=Path(root)/".env"
            file.write_text('DB_PORT=3307\nDB_PASSWORD="literal${VALUE}"\nDB_NAME=fixture\nAIMMS_ADMIN_TOKEN=not_loaded\n')
            file.chmod(0o600)
            env={"DB_PORT":"3308"}
            load_environment(("DB_PORT","DB_PASSWORD","DB_NAME"),env,file)
            self.assertEqual(env,{"DB_PORT":"3308","DB_PASSWORD":"literal${VALUE}","DB_NAME":"fixture"})
            with self.assertRaises(ValueError):load_environment((),{},file.with_name("missing"))
            if os.name!="nt":
                file.chmod(0o644)
                with self.assertRaises(ValueError):load_environment((),{},file)
    def test_database_settings(self):
        env={"DB_HOST":"127.0.0.1","DB_NAME":"fixture","DB_USER":"fixture","DB_PASSWORD":"fixture-only"}
        self.assertEqual(database_settings({**env,"DB_PORT":"3307"})["port"],3307)
        for override in ({"DB_PORT":"65536"},{"DB_NAME":"bad-name"},{"DB_USER":"root"},{"DB_PASSWORD":"replace_with_example"},{"DB_HOST":"db.example.test"}):
            with self.assertRaises(ValueError):database_settings({**env,**override})
if __name__=="__main__":unittest.main()
