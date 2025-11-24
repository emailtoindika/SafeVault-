using Microsoft.Data.SqlClient;
using BCrypt.Net;

namespace SecurityAndAuth;

public  class ValidationService
{
    int inputMaxLength = 100;
    string allowedSpecialCharacters = "!@#$%^&*?";
    private readonly string _sqlConnectionString;

    public ValidationService(IConfiguration  config)
    {
        _sqlConnectionString = config.GetConnectionString("sqlConnectionString");
    }

    public User LoginUser(string username, string password)
    {
        try
        {

            // Validate input fields
            if (!InputValidationHelper.IsValidInput(username, inputMaxLength) 
                || !InputValidationHelper.IsValidInput(password, inputMaxLength,allowedSpecialCharacters))
                return null;
            
            // validate XSS 
            if (!InputValidationHelper.IsValidXSSInput(username) 
                || !InputValidationHelper.IsValidXSSInput(password)) 
                return null;
                
            // SQL query
            string query = "SELECT UserName, Email, Password, Role FROM Users WHERE Username = @Username";

            // Create connection
            using (var connection = new SqlConnection(_sqlConnectionString))
            {

                using (var command = new SqlCommand(query, connection))
                {

                    command.Parameters.AddWithValue("@Username", username);

                    connection.Open();

                    using (SqlDataReader reader = command.ExecuteReader())
                    {
                        if (reader.Read()) // moves to the first row
                        {
                            string dbUserName = reader["Username"].ToString();
                            string dbEmail = reader["Email"].ToString();
                            string dbPasswordHash = reader["Password"].ToString();
                            string dbRole = reader["Role"].ToString();





                            // varify the usre password
                            if (BCrypt.Net.BCrypt.Verify(password, dbPasswordHash))
                            {
                                // return the user object
                                return new User(){
                                    UserName = dbUserName,
                                    Email = dbEmail,
                                    Role = dbRole
                                };
                            }
                                
                            // return null
                            return null;
                        }
                        else
                        {
                             // return null
                            return null;
                        }
                    }
                }
            }
        }
        catch (Exception ex)
        {
            throw;
        }
    }

    public bool Register(User user)
    {
        // Validate input fields
        if (!InputValidationHelper.IsValidInput(user.UserName, inputMaxLength) 
            || !InputValidationHelper.IsValidEmail(user.Email, inputMaxLength, allowedSpecialCharacters))
            return false;
        
        // validate XSS 
        if (!InputValidationHelper.IsValidXSSInput(user.UserName) 
            || !InputValidationHelper.IsValidXSSInput(user.Email)) 
            return false;

        // encrypt the password
        string passwordHash = BCrypt.Net.BCrypt.HashPassword(user.Password);

        // SQL query
        string query = "INSERT INTO Users (Username, Email, Password, Role) VALUES (@Username, @Email, @Password, @Role)";

        // Create connection
        using (var connection = new SqlConnection(_sqlConnectionString))
        {
            using (var command = new SqlCommand(query, connection))
            {

                command.Parameters.AddWithValue("@Username", user.UserName);
                command.Parameters.AddWithValue("@Email", user.Email);
                command.Parameters.AddWithValue("@Password", passwordHash);
                command.Parameters.AddWithValue("@Role", user.Role);

                connection.Open();

                int rowsAffected = command.ExecuteNonQuery();
                return rowsAffected > 0;
            }
        }
    }
}

