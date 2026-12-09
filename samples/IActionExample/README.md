# MyAction example

To build a plugin DLL file for Transformer, follow the steps below.

1. Copy `MyAction.fs.example` to `MyAction.fs`.
2. Modify `MyAction.fs` as you want. An action implements `IAction`,
   `ICancellableAction`, and `IActionMetadataProvider`; Transformer refuses to
   load one that lacks any of them.
3. Run `dotnet build` or `dotnet build -c Release` to get `MyAction.dll`, which
   should be located at `bin/Debug/net11.0` or `bin/Release/net11.0`.
4. Load the DLL into Transformer with the `-d` option. From the repository
   root:

   ```sh
   dotnet run -c Release --project src/RearEnd/Transformer -- \
     repl -d samples/IActionExample/bin/Debug/net11.0/MyAction.dll
   ```

   The action is then called like any other, e.g., `binary |> @myaction`.
