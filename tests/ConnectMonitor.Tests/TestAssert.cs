using System;
using System.Collections.Generic;
using System.Globalization;

namespace ConnectMonitor.Tests;

/// <summary>Assertions with messages that name the expected and the actual value.</summary>
internal static class TestAssert
{
    public static void AreEqual<T>(T expected, T actual, string because)
    {
        if (!EqualityComparer<T>.Default.Equals(expected, actual))
        {
            Fail(string.Format(
                CultureInfo.InvariantCulture,
                "{0}: expected <{1}>, got <{2}>",
                because,
                expected?.ToString() ?? "null",
                actual?.ToString() ?? "null"));
        }
    }

    public static void AreNotEqual<T>(T unexpected, T actual, string because)
    {
        if (EqualityComparer<T>.Default.Equals(unexpected, actual))
        {
            Fail(string.Format(
                CultureInfo.InvariantCulture,
                "{0}: value must differ from <{1}>",
                because,
                unexpected?.ToString() ?? "null"));
        }
    }

    public static void IsTrue(bool condition, string because)
    {
        if (!condition)
        {
            Fail(because + ": the condition is false");
        }
    }

    public static void IsFalse(bool condition, string because)
    {
        if (condition)
        {
            Fail(because + ": the condition is true");
        }
    }

    public static void IsNull(object? value, string because)
    {
        if (value != null)
        {
            Fail(because + ": expected null, got <" + value + ">");
        }
    }

    public static void IsNotNull(object? value, string because)
    {
        if (value == null)
        {
            Fail(because + ": expected a value, got null");
        }
    }

    public static TException Throws<TException>(Action action, string because)
        where TException : Exception
    {
        try
        {
            action();
        }
        catch (TException exception)
        {
            return exception;
        }
        catch (Exception other)
        {
            Fail(string.Format(
                CultureInfo.InvariantCulture,
                "{0}: expected {1}, got {2}",
                because,
                typeof(TException).Name,
                other.GetType().Name));
        }

        Fail(string.Format(
            CultureInfo.InvariantCulture,
            "{0}: expected {1}, nothing was thrown",
            because,
            typeof(TException).Name));
        throw new InvalidOperationException("unreachable");
    }

    public static void Fail(string message)
    {
        throw new TestFailureException(message);
    }
}

/// <summary>A failed assertion; the runner prints its message as the reason.</summary>
internal sealed class TestFailureException : Exception
{
    public TestFailureException(string message)
        : base(message)
    {
    }
}
