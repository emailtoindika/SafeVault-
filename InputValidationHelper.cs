using System;
using System.Text.RegularExpressions;

namespace SecurityAndAuth;
public static class InputValidationHelper
{

    public static bool IsValidInput(string input, int maxLength,string allowSpecialCharacters = "")
    {
        // check for null or empty and length
        if (string.IsNullOrWhiteSpace(input) || input.Length > maxLength)
            return false;

        // check the character length
        if (input.Length > maxLength)
            return false;

        // convert to set of unique char from the string
        var validCharacters = allowSpecialCharacters.ToHashSet();
        return input.All(c=> char.IsLetterOrDigit(c) || validCharacters.Contains(c));
    }
    
    public static bool IsValidEmail(string input, int maxLength,string allowSpecialCharacters = "")
    { 
        if (string.IsNullOrWhiteSpace(input))
            return false;

        // check the character length
        if (input.Length > maxLength)
            return false;
        
        // Convert to lowercase and trim
        string sanitized = input.Trim().ToLower();
      
        // Validate basic email format
        if (!Regex.IsMatch(sanitized, @"^[^@\s]+@[^@\s]+\.[^@\s]+$"))
            return false;
        
        // return true if all checks passed
        return true;
    }

    public static bool IsValidXSSInput(string input)
    {
        // validate input null and whitspaces
        if (string.IsNullOrWhiteSpace(input))
            return false;
        
        // check the XSS inputs are in the string
        if (input.ToLower().Contains("<script") 
            || input.ToLower().Contains("<iframe")
            || input.ToLower().Contains("&lt;script"))
            return false;
        
        // return true
        return true;
        
    }
}