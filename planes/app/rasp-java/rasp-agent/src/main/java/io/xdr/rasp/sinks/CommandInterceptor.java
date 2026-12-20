package io.xdr.rasp.sinks;

import io.xdr.rasp.bridge.RaspRuntimeClient;
import io.xdr.rasp.bridge.Verdict;
import io.xdr.rasp.context.ContextHolder;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import java.util.StringTokenizer;

/**
 * OS command execution sink interceptor for {@link ProcessBuilder} and {@link Runtime#exec}.
 */
public final class CommandInterceptor {

    private static final Set<String> SHELL_LAUNCHERS =
            Set.of(
                    "sh",
                    "bash",
                    "dash",
                    "ash",
                    "zsh",
                    "ksh",
                    "csh",
                    "tcsh",
                    "cmd",
                    "cmd.exe",
                    "powershell",
                    "powershell.exe",
                    "pwsh",
                    "pwsh.exe");

    private static final Set<String> SHELL_EXEC_FLAGS =
            Set.of(
                    "-c",
                    "-ec",
                    "-lc",
                    "/c",
                    "/k",
                    "-command",
                    "-encodedcommand",
                    "-enc");

    private final RaspRuntimeClient client;

    public CommandInterceptor(RaspRuntimeClient client) {
        this.client = Objects.requireNonNull(client, "client");
    }

    /** Inspects a {@link ProcessBuilder} prior to {@code start()}. */
    public Verdict checkProcessBuilder(ProcessBuilder builder) {
        if (builder == null) {
            return Verdict.allow();
        }
        return checkCommand(builder.command());
    }

    /** Inspects an {@code argv} command list ({@code ProcessBuilder} / {@code Runtime.exec(String[])}). */
    public Verdict checkCommand(List<String> command) {
        if (command == null || command.isEmpty()) {
            return Verdict.allow();
        }
        String program = command.get(0);
        List<String> args =
                command.size() > 1 ? command.subList(1, command.size()) : Collections.emptyList();
        return checkProcess(program, args, false);
    }

    /** Inspects a {@code String[]} command array ({@code Runtime.exec(String[])}). */
    public Verdict checkCommand(String[] cmdArray) {
        if (cmdArray == null || cmdArray.length == 0) {
            return Verdict.allow();
        }
        return checkCommand(Arrays.asList(cmdArray));
    }

    /**
     * Inspects a single command-line string passed to {@code Runtime.exec(String)}.
     *
     * <p>When token 0 is a shell launcher ({@code sh}, {@code bash}, {@code dash}, {@code zsh},
     * {@code cmd}, {@code cmd.exe}, {@code powershell}, etc.) followed by a shell execution flag
     * ({@code -c}, {@code -ec}, {@code /c}, etc.), the remaining tokens are reassembled (unwrapping
     * matching enclosing quotes around the script) and evaluated with {@code viaShell = true} so
     * whitespace-split shell payloads such as {@code sh -c 'echo ok; id'} cannot evade analysis.
     */
    public Verdict checkRuntimeExec(String commandLine) {
        if (commandLine == null || commandLine.isBlank()) {
            return Verdict.allow();
        }
        StringTokenizer st = new StringTokenizer(commandLine);
        if (!st.hasMoreTokens()) {
            return Verdict.allow();
        }
        String program = st.nextToken();
        List<String> args = new ArrayList<>();
        while (st.hasMoreTokens()) {
            args.add(st.nextToken());
        }
        if (isShellLauncher(program)) {
            int flagIdx = findShellExecFlagIndex(args);
            if (flagIdx >= 0 && flagIdx + 1 < args.size()) {
                String joined = String.join(" ", args.subList(flagIdx + 1, args.size()));
                String script = unwrapOuterMatchingQuotes(joined);
                return checkProcess(script, Collections.emptyList(), true);
            }
        }
        return checkProcess(program, args, false);
    }

    /** Inspects a command string executed through a shell interpreter ({@code via_shell = true}). */
    public Verdict checkShellCommand(String shellCommand) {
        if (shellCommand == null || shellCommand.isBlank()) {
            return Verdict.allow();
        }
        return checkProcess(shellCommand, Collections.emptyList(), true);
    }

    /** Core command evaluation entrypoint delegating to native Rust {@code CommandExec} analyzer. */
    public Verdict checkProcess(String program, List<String> args, boolean viaShell) {
        if (program == null || program.isEmpty()) {
            return Verdict.allow();
        }
        Verdict verdict =
                client.evaluateCommand(
                        ContextHolder.current(),
                        program,
                        args == null ? Collections.emptyList() : args,
                        viaShell);
        client.enforceVerdict(verdict, "CommandExec sink (" + program + ")", null);
        return verdict;
    }

    private static boolean isShellLauncher(String program) {
        if (program == null || program.isBlank()) {
            return false;
        }
        String trimmed = program.trim();
        int slash = Math.max(trimmed.lastIndexOf('/'), trimmed.lastIndexOf('\\'));
        String base = (slash >= 0 ? trimmed.substring(slash + 1) : trimmed).toLowerCase(Locale.ROOT);
        return SHELL_LAUNCHERS.contains(base);
    }

    private static int findShellExecFlagIndex(List<String> args) {
        for (int i = 0; i < args.size(); i++) {
            String flag = args.get(i).toLowerCase(Locale.ROOT);
            if (SHELL_EXEC_FLAGS.contains(flag)) {
                return i;
            }
        }
        return -1;
    }

    /**
     * Unwraps a single enclosing pair of single or double quotes when the opening quote at index 0
     * is closed only at the final character (e.g., {@code 'echo ok; id'} -> {@code echo ok; id}).
     */
    private static String unwrapOuterMatchingQuotes(String raw) {
        String s = raw.trim();
        if (s.length() < 2) {
            return s;
        }
        char first = s.charAt(0);
        char last = s.charAt(s.length() - 1);
        if ((first == '\'' && last == '\'') || (first == '"' && last == '"')) {
            for (int i = 1; i < s.length() - 1; i++) {
                char c = s.charAt(i);
                if (first == '"' && c == '\\' && i + 1 < s.length() - 1) {
                    i++;
                    continue;
                }
                if (c == first) {
                    return s;
                }
            }
            return s.substring(1, s.length() - 1);
        }
        return s;
    }
}
