import com.daml.ledger.javaapi.data.Identifier;
import note.Note;
import note.Note_Edit;

/**
 * The Note commands, built with the Java bindings `dpm codegen-java` generates, as the JSON the page signs: a Java
 * backend answers it, and the page hands it to `prepareExecuteAndWait`.
 *
 * <p>Prints one command: {@code create <owner> <text>} or {@code edit <contract id> <new text>}.
 */
public final class Commands {
  static String createNote(String owner, String text) {
    return """
        {"CreateCommand":{"templateId":"%s","createArguments":%s}}"""
        .formatted(templateId(), new Note(owner, text).toJson());
  }

  static String editNote(Note.ContractId note, String newText) {
    return """
        {"ExerciseCommand":{"templateId":"%s","contractId":"%s","choice":"%s","choiceArgument":%s}}"""
        .formatted(
            templateId(),
            note.contractId,
            Note.CHOICE_Note_Edit.name,
            new Note_Edit(newText).toJson());
  }

  /** The template by package name: {@code #canton-privy-note:Note:Note}. */
  private static String templateId() {
    Identifier id = Note.TEMPLATE_ID;
    return id.getPackageId() + ":" + id.getModuleName() + ":" + id.getEntityName();
  }

  public static void main(String[] args) {
    System.out.println(
        args[0].equals("create")
            ? createNote(args[1], args[2])
            : editNote(new Note.ContractId(args[1]), args[2]));
  }
}
