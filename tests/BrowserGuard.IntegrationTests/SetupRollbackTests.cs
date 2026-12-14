namespace BrowserGuard.IntegrationTests;

public sealed class SetupRollbackTests
{
    [Fact]
    public void FailedScmRollbackStillRestoresFilesAndRegistration()
    {
        var installationFailure = new IOException("Service start failed.");
        var scmFailure = new IOException("Previous service configuration could not be restored.");
        var restored = new List<string>();

        var error = Assert.Throws<AggregateException>(() => ProductSetup.RollBack(installationFailure,
            () => throw scmFailure,
            () => restored.Add("browser"),
            () => restored.Add("broker"),
            () => restored.Add("application"),
            () => restored.Add("registration")));

        Assert.Equal([installationFailure, scmFailure], error.InnerExceptions);
        Assert.Equal(["browser", "broker", "application", "registration"], restored);
    }
    [Theory]
    [InlineData(true, 0)]
    [InlineData(true, 1)]
    [InlineData(true, 2)]
    [InlineData(false, 0)]
    [InlineData(false, 2)]
    public void InterruptedUpdateRestoresDirectoriesAndCanRepeat(bool originallyInstalled, int movesCompleted)
    {
        var root = Directory.CreateTempSubdirectory("claudium-rollback-");
        try
        {
            var current = Path.Combine(root.FullName, "current");
            var stage = Path.Combine(root.FullName, "stage");
            var backup = Path.Combine(root.FullName, "backup");
            Directory.CreateDirectory(stage);
            File.WriteAllText(Path.Combine(stage, "new"), "new installation");
            if (originallyInstalled)
            {
                Directory.CreateDirectory(current);
                File.WriteAllText(Path.Combine(current, "old"), "original installation");
                if (movesCompleted >= 1)
                {
                    Directory.Move(current, backup);
                }
            }

            if (movesCompleted == 2)
            {
                Directory.Move(stage, current);
            }

            ProductSetup.RestoreSwap(current, stage, backup, originallyInstalled);
            ProductSetup.RestoreSwap(current, stage, backup, originallyInstalled);

            Assert.Equal(originallyInstalled, Directory.Exists(current));
            if (originallyInstalled)
            {
                Assert.Equal("original installation", File.ReadAllText(Path.Combine(current, "old")));
            }

            Assert.False(Directory.Exists(backup));
            Assert.Equal("new installation", File.ReadAllText(Path.Combine(stage, "new")));
        }
        finally
        {
            root.Delete(recursive: true);
        }
    }
}
